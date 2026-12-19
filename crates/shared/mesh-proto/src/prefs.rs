//! 사용자별 개인 설정: `mesh-prefs`가 저장하고 Sumunjang 앱이 여러 기기에서 맞춘다(`{ME_PREFS}/{kind}`).
//!
//! 내용(`data`)은 앱이 정한 JSON이고 서버는 해석하지 않는다. 비밀(비밀번호, 키, 토큰)은 넣지 않는다.
//! 서버는 비밀처럼 보이는 키에 값이 있으면 거절한다. 비밀은 기기마다 OS 키체인에 둔다.
//!
//! 동시 수정: 쓸 때 읽었던 `revision`을 `base_revision`으로 보낸다. 그 사이 다른 기기가 바꿨으면
//! 409와 함께 지금 문서를 돌려주고, 앱이 합쳐서 다시 보낸다.

use serde::{Deserialize, Serialize};

/// 개인 원격접속 연결(폴더·연결 트리, 비밀 없음).
pub const KIND_TERM_CONNECTIONS: &str = "term_connections";
/// 개인 VPN 프로필 설정(비밀 없음).
pub const KIND_VPN_PROFILES: &str = "vpn_profiles";
/// 사용자가 앱에서 정한 라우팅 규칙.
pub const KIND_ROUTES: &str = "routes";
/// 서버가 받는 종류 전부.
pub const KINDS: &[&str] = &[KIND_TERM_CONNECTIONS, KIND_VPN_PROFILES, KIND_ROUTES];

/// 저장된 문서 하나. 아직 없으면 `revision` 0, `data` null.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefsDoc {
    pub kind: String,
    pub revision: u64,
    #[serde(default)]
    pub data: serde_json::Value,
    /// 마지막으로 바뀐 때(유닉스 초). 없으면 0.
    #[serde(default)]
    pub updated_at: i64,
}

/// `PUT {ME_PREFS}/{kind}` 본문.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutPrefs {
    /// 읽었던 문서의 `revision`. 처음 쓰면 0.
    pub base_revision: u64,
    pub data: serde_json::Value,
}
