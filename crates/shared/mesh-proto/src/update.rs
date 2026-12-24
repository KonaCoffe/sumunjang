//! 자체 업데이트 정보(설계 4.7): `GET /api/v1/updates/{os}/{channel}`.
//!
//! 서버는 빌드가 미리 서명해 둔 파일을 그대로 돌려준다. 서버는 서명 키를 갖지 않고, 서명을 만들거나 고치지 않는다.
//! 클라이언트는 내장한 릴리스 공개키로 서명을 확인한 뒤에만 내용을 믿는다(검증: `mesh-update` crate).
//!
//! 형식
//! ```json
//! {
//!   "format": 1,
//!   "payload": "<base64(UpdateManifest JSON 바이트)>",
//!   "signatures": [{ "key_id": "<공개키 앞 8바이트 hex>", "sig": "<base64(Ed25519 서명 64바이트)>" }]
//! }
//! ```
//! - 서명 대상은 [`signed_bytes`]: `b"sumunjang-update-v1\0"` + `payload`를 base64로 푼 바이트.
//!   JSON을 다시 직렬화하지 않고 받은 바이트 그대로 확인하므로 정규화 문제가 없다.
//! - `signatures`가 여럿이면 키 교체 기간에 옛 키와 새 키로 함께 서명한 것이다. 내장 키 하나라도 맞으면 된다.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// [`SignedManifest::format`]의 현재 값.
pub const FORMAT: u32 = 1;

/// 서명 대상 앞에 붙이는 영역 구분 문자열. 다른 용도의 Ed25519 서명이 업데이트 정보로 쓰이지 않게 한다.
pub const SIGNING_CONTEXT: &[u8] = b"sumunjang-update-v1\0";

/// 서버가 돌려주는 서명된 업데이트 정보.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub format: u32,
    /// [`UpdateManifest`] JSON의 base64(표준, 패딩 있음).
    pub payload: String,
    pub signatures: Vec<ManifestSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    /// 서명한 공개키의 앞 8바이트(hex 16자). 키를 고르는 힌트일 뿐 신뢰 근거가 아니다.
    pub key_id: String,
    /// Ed25519 서명 64바이트의 base64.
    pub sig: String,
}

/// 서명 안쪽 내용. 클라이언트는 서명을 확인한 뒤에만 이 값을 읽는다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// 제품 이름. 다른 제품의 정보를 잘못 받지 않게 확인한다.
    pub product: String,
    /// `macos` | `windows` | `linux`. 요청한 OS와 같아야 한다.
    pub os: String,
    /// 배포 채널(`stable`, `beta` 등). 요청한 채널과 같아야 한다.
    pub channel: String,
    /// 점으로 나눈 숫자(`0.2.0`). 실행 중인 버전보다 높아야 설치한다(되돌리기 공격 방지).
    pub version: String,
    /// 발행 시각(Unix 초).
    pub published_at: u64,
    /// 이 시각(Unix 초)이 지나면 정보를 믿지 않는다. 옛 정보를 계속 보여 주어 업데이트를 막는 공격을 줄인다.
    /// 0이면 기한 없음.
    #[serde(default)]
    pub expires_at: u64,
    /// 이보다 낮은 버전은 반드시 업데이트해야 한다(선택).
    #[serde(default)]
    pub min_version: Option<String>,
    /// 설치 파일. 서비스와 앱을 함께 바꾸므로(설계 4.7) 보통 OS별 설치 파일 하나다.
    pub artifacts: Vec<Artifact>,
    /// 릴리스 노트(사용자에게 보여 줄 짧은 글).
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// `pkg`(macOS) | `setup-exe`(Windows, Inno Setup) 등.
    pub kind: String,
    /// 내려받을 주소. 서명이 해시를 묶으므로 주소 자체는 믿지 않아도 된다.
    pub url: String,
    pub size: u64,
    /// SHA-256 hex(소문자 64자).
    pub sha256: String,
}

/// 서명 대상 바이트.
pub fn signed_bytes(payload: &[u8]) -> Vec<u8> {
    let mut m = SIGNING_CONTEXT.to_vec();
    m.extend_from_slice(payload);
    m
}

impl SignedManifest {
    /// `payload`를 base64로 푼 바이트(서명 확인 전, 그대로는 믿지 않는다).
    pub fn payload_bytes(&self) -> Result<Vec<u8>, base64::DecodeError> {
        base64::engine::general_purpose::STANDARD.decode(&self.payload)
    }
}

/// OS 경로 조각으로 받는 값.
pub const OSES: &[&str] = &["macos", "windows", "linux"];

/// 채널 이름 규칙: 소문자·숫자·하이픈, 1~32자. 서버가 파일 이름으로 쓰므로 경로 문자를 막는다.
pub fn is_channel_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// 점으로 나눈 숫자 버전. 숫자가 아닌 조각이 있으면 `None`.
pub fn parse_version(v: &str) -> Option<Vec<u32>> {
    v.split('.').map(|p| p.parse::<u32>().ok()).collect()
}

/// `a`가 `b`보다 높은 버전인가. 모자란 자리는 0으로 본다. 어느 한쪽이라도 형식이 틀리면 false.
pub fn is_newer(a: &str, b: &str) -> bool {
    let (Some(mut a), Some(mut b)) = (parse_version(a), parse_version(b)) else { return false };
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

// ---- 중앙 배포 신호 ----

/// 서버가 기기에 보내는 배포 신호. [`crate::control::NetMap::update`]와 [`UpdateReply::order`]에 실린다.
///
/// 신호는 "지금 이 버전으로 올려라"일 뿐이고 설치 파일을 믿는 근거가 아니다. 기기는 자기 채널의 [`SignedManifest`]를
/// 받아 내장 릴리스 공개키로 확인하고, 그 버전이 `version`과 같고 실행 중인 버전보다 높을 때만 설치한다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOrder {
    /// 배포 번호.
    pub rollout_id: u64,
    pub version: String,
    /// 0부터 이 시간(초) 사이에서 기기가 무작위로 골라 기다린 뒤 받는다(한꺼번에 몰리지 않게).
    #[serde(default)]
    pub spread_secs: u32,
}

/// 기기의 업데이트 상태.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// 진행 중인 업데이트가 없다.
    #[default]
    Idle,
    /// 차례나 조건(로그인한 사용자 등)을 기다린다.
    Waiting,
    Downloading,
    Installing,
    Installed,
    /// 이 배포는 더 시도하지 않는다. 까닭은 [`UpdateReport::detail`].
    Failed,
    /// 이 기기의 설정(`auto_update: false`)이 막았다.
    Disabled,
    /// 이 판이 모르는 값(새 agent가 보낸 것).
    #[serde(other)]
    Unknown,
}

/// `POST /api/v1/mesh/update`(기기 토큰): 지금 버전과 업데이트 상태 보고. 응답은 [`UpdateReply`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub agent_version: String,
    pub channel: String,
    #[serde(default)]
    pub state: UpdateState,
    /// `state`가 가리키는 배포.
    #[serde(default)]
    pub rollout_id: Option<u64>,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReply {
    /// 지금 이 기기가 따라야 할 배포. 없으면 할 일이 없다.
    #[serde(default)]
    pub order: Option<UpdateOrder>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_states_from_a_newer_agent_still_parse() {
        let r: UpdateReport = serde_json::from_str(r#"{"agent_version":"1.0","channel":"stable","state":"paused_by_moon"}"#).unwrap();
        assert_eq!((r.state, r.rollout_id), (UpdateState::Unknown, None));
        assert_eq!(serde_json::from_str::<UpdateReply>("{}").unwrap().order, None);
    }

    #[test]
    fn channel_names_cannot_escape_a_directory() {
        assert!(is_channel_name("stable"));
        assert!(is_channel_name("beta-2"));
        for bad in ["", "..", "a/b", "A", "stable.json", "a\\b", &"x".repeat(33)] {
            assert!(!is_channel_name(bad), "{bad}");
        }
    }

    #[test]
    fn signed_bytes_are_prefixed_with_the_context() {
        assert_eq!(signed_bytes(b"{}"), b"sumunjang-update-v1\0{}".to_vec());
    }
}
