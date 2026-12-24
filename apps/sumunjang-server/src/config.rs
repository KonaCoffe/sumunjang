//! 통합 서버 설정. 파일 하나(JSON)와 명령줄 인자. 모듈별 세부 설정은 각 모듈의 저장소에 있다.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// 평문 HTTP 리스너. **모든 경로**(콘솔·관리 API 포함)를 건다.
    /// `edge`를 쓰면 루프백 주소만 허용한다(SSH 터널·비상 접속용). `edge`가 없으면 앞단 프록시 뒤에서 쓴다.
    pub listen: SocketAddr,
    /// 외부에 보이는 기준 URL(예: `https://mesh.example.com`). SSO issuer로도 쓴다.
    pub public_url: Option<String>,
    /// 모든 상태 파일의 위치.
    pub data_dir: PathBuf,
    /// STUN(UDP) 리스너. 예: `0.0.0.0:3478`. 없으면 열지 않는다.
    pub stun_listen: Option<SocketAddr>,
    /// 제어 서버 설정(주소 풀, 키 수명, DNS, 중계 목록 등).
    pub control: mesh_control::ControlConfig,
    /// 내장 HTTPS(`mesh-edge`). 없으면 `listen`의 평문 HTTP만 연다(앞단 프록시 뒤에서 쓸 때).
    pub edge: Option<mesh_edge::EdgeConfig>,
    /// Tailscale 호환 서브 앱(`mesh-ts-compat`). 기본 꺼짐. 켜려면 `public_url`이 필요하다.
    pub ts_compat: mesh_ts_compat::TsCompatConfig,
    /// 비밀번호 없는 원격 로그인을 허가받을 수 있는 OAuth 클라이언트 ID(수문장 앱). 비우면 아무도 허가받지 못한다.
    pub remote_login_clients: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:4000".parse().unwrap(),
            public_url: None,
            data_dir: PathBuf::from("data"),
            stun_listen: None,
            control: mesh_control::ControlConfig::default(),
            edge: None,
            ts_compat: mesh_ts_compat::TsCompatConfig::default(),
            remote_login_clients: vec!["sumunjang-app".into()],
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("설정 파일 {}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("설정 파일 {} 형식 오류: {e}", path.display()))
    }

    /// 서로 맞지 않는 설정을 시작 전에 막는다.
    ///
    /// - `edge`가 있으면 `listen`은 루프백이어야 한다. 평문 리스너에는 관리 경로가 모두 걸리므로
    ///   공인 주소에 열면 공개·tailnet 분리(설계 3.9)가 무너진다.
    /// - `edge.tailnet_bind`와 `edge.public_bind`는 같은 주소일 수 없다.
    /// - ACME를 쓰면 도메인은 올바른 호스트 이름, 연락처는 `mailto:주소@…`여야 한다
    ///   (배포 예시의 자리표시자 `MESH_DOMAIN`, `OPS_EMAIL`을 그대로 두면 여기서 막힌다).
    pub fn validate(&self) -> anyhow::Result<()> {
        let Some(edge) = &self.edge else { return Ok(()) };
        if !self.listen.ip().is_loopback() {
            anyhow::bail!(
                "edge를 쓸 때 listen({})은 루프백(127.0.0.1 또는 ::1)이어야 합니다. 평문 리스너에는 관리 경로가 모두 걸립니다",
                self.listen
            );
        }
        // 포트 0(시험용, OS가 따로 배정)은 같은 주소가 아니다.
        if edge.public_bind.port() != 0 && edge.tailnet_bind == Some(edge.public_bind) {
            anyhow::bail!("edge.tailnet_bind와 edge.public_bind가 같습니다({}). 관리 경로가 공개됩니다", edge.public_bind);
        }
        if let (Some(t), true) = (edge.tailnet_bind, edge.public_bind.ip().is_unspecified()) {
            if t.port() == edge.public_bind.port() && !t.ip().is_loopback() && t.ip().is_ipv4() == edge.public_bind.is_ipv4() {
                // 0.0.0.0:443과 100.64.0.1:443은 OS가 막는다(EADDRINUSE). 미리 알려 준다.
                tracing::warn!(
                    "edge.public_bind {}와 tailnet_bind {}가 같은 포트입니다. 와일드카드 주소와 겹쳐 바인드가 실패할 수 있습니다",
                    edge.public_bind,
                    t
                );
            }
        }
        if edge.cert.mode == mesh_edge::CertMode::Acme {
            let acme = &edge.cert.acme;
            if acme.domains.is_empty() {
                anyhow::bail!("edge.cert.acme.domains가 비어 있습니다");
            }
            if let Some(d) = acme.domains.iter().find(|d| !is_hostname(d)) {
                anyhow::bail!("edge.cert.acme.domains의 {d}는 올바른 호스트 이름이 아닙니다(자리표시자를 채우세요)");
            }
            if let Some(c) = acme.contact.iter().find(|c| !c.strip_prefix("mailto:").is_some_and(|m| m.contains('@'))) {
                anyhow::bail!("edge.cert.acme.contact의 {c}는 mailto:주소 형식이어야 합니다");
            }
            let host = self.public_url.as_deref().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_ascii_lowercase));
            if let Some(h) = host {
                if !acme.domains.iter().any(|d| d.eq_ignore_ascii_case(&h)) {
                    tracing::warn!("public_url의 호스트 {h}가 ACME 도메인 {:?}에 없습니다. 클라이언트가 인증서 이름 오류를 볼 수 있습니다", acme.domains);
                }
            }
        }
        Ok(())
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.data_dir.join("identity")
    }

    /// 서명된 업데이트 정보(`<os>/<channel>.json`)를 두는 곳(설계 4.7, `updates.rs`).
    pub fn updates_dir(&self) -> PathBuf {
        self.data_dir.join("updates")
    }

    /// 제어·기준정보 모듈이 함께 쓰는 SQLite 파일.
    /// 앱 설치 파일을 두는 곳(`/api/v1/downloads`).
    pub fn downloads_dir(&self) -> PathBuf {
        self.data_dir.join("downloads")
    }

    pub fn mesh_db(&self) -> PathBuf {
        self.data_dir.join("mesh.db")
    }
}

/// DNS 호스트 이름(글자·숫자·하이픈, 점으로 나눔, 조각 63자, 전체 253자). 와일드카드·밑줄은 받지 않는다.
fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_unknown_fields() {
        let c: ServerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c.listen.port(), 4000);
        assert_eq!(c.mesh_db(), PathBuf::from("data/mesh.db"));
        assert!(serde_json::from_str::<ServerConfig>(r#"{"lisen":"0.0.0.0:1"}"#).is_err());
        assert!(!c.ts_compat.enabled, "Tailscale 호환은 기본 꺼짐");
        assert!(c.validate().is_ok());
    }

    #[test]
    fn edge_requires_loopback_plain_listener() {
        let mut c = ServerConfig { edge: Some(mesh_edge::EdgeConfig::default()), ..Default::default() };
        assert!(c.validate().is_ok(), "기본 listen은 127.0.0.1");
        c.listen = "0.0.0.0:4000".parse().unwrap();
        assert!(c.validate().is_err(), "edge와 공인 평문 리스너를 함께 열지 않는다");
        c.listen = "[::1]:4000".parse().unwrap();
        assert!(c.validate().is_ok());
        let e = c.edge.as_mut().unwrap();
        e.tailnet_bind = Some(e.public_bind);
        assert!(c.validate().is_err(), "공개와 tailnet이 같은 주소면 안 된다");
        // edge 없이(앞단 프록시 뒤) 공인 평문 리스너는 그대로 허용한다(기존 동작).
        let c = ServerConfig { listen: "0.0.0.0:4000".parse().unwrap(), ..Default::default() };
        assert!(c.validate().is_ok());
    }

    /// 배포 예시의 자리표시자를 시험 값으로 바꿔 읽는다.
    fn example(text: &str) -> ServerConfig {
        let text = text
            .replace("MESH_DOMAIN", "mesh.example.com")
            .replace("OPS_EMAIL", "ops@example.com")
            .replace("OLD_TAILNET_IP", "100.64.0.5");
        let c: ServerConfig = serde_json::from_str(&text).expect("배포 예시 설정이 형식에 맞아야 한다");
        c.validate().expect("배포 예시 설정이 검사를 통과해야 한다");
        c
    }

    #[test]
    fn placeholders_fail_check() {
        let raw = include_str!("../../../deploy/linux/mesh-server.example.json");
        let c: ServerConfig = serde_json::from_str(raw).unwrap();
        assert!(c.validate().is_err(), "자리표시자를 채우지 않으면 --check-config가 실패해야 한다");
        assert!(is_hostname("mesh.1-2-3-4.sslip.io") && !is_hostname("*.example.com") && !is_hostname("MESH_DOMAIN"));
    }

    #[test]
    fn deploy_examples_parse() {
        let c = example(include_str!("../../../deploy/linux/mesh-server.example.json"));
        let edge = c.edge.unwrap();
        assert_eq!(edge.cert.mode, mesh_edge::CertMode::Acme);
        assert_eq!(edge.cert.acme.directory, mesh_edge::AcmeDirectory::LetsEncryptStaging, "예시는 스테이징으로 시작한다");
        assert!(edge.cert.acme.accept_tos);
        assert_eq!(edge.public_bind.port(), 443);
        let t = edge.tailnet_bind.unwrap();
        assert!(c.control.ipv4_pool.contains(&t.ip().to_string().parse::<std::net::Ipv4Addr>().unwrap()), "tailnet 주소는 메시 풀 안");
        assert!(c.control.reserved_ipv4.iter().any(|a| std::net::IpAddr::V4(*a) == t.ip()), "tailnet 주소는 기기에 주지 않는다");

    }
}
