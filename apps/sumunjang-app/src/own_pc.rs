//! 서버가 준 원격 대상(`GET /api/v1/me/desk`, agent가 기기 토큰으로 받아 준다)을 관리 연결로 보이고,
//! 내 PC에는 비밀번호 없이 접속한다(설계: `docs/remote-sso-login.md`).
//!
//! 접속할 때마다 일회용 SSH 키를 메모리에 만들고, SSO access token으로 서버의 허가를 받는다.
//! 서버가 알려 준 호스트 키와 정확히 같은 PC에만 연결한다.

use mesh_proto::desk::{DeskCatalog, DeskMethod, DeskTarget};
use mesh_proto::remote::{Grant, GrantRequest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;
use term_model::{Conn, Kind, Node, Protocol};
use term_proto_ssh::keylogin::{KeyLogin, KeyLoginError, OneTimeKey};

/// 아래 두 문구를 바꾸면 web/app/src/lib/logic.ts `asksPcPassword`도 바꾼다(화면이 이 문구로 비밀번호 창을 띄운다).
pub const NEEDS_PASSWORD: &str = "이 장비에서 처음 접속합니다. 대상 PC의 비밀번호가 한 번 필요합니다";
pub const WRONG_PASSWORD: &str = "대상 PC의 비밀번호가 맞지 않습니다";

/// 화면이 관리 연결 옆에 보이는 것.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetView {
    pub own: bool,
    pub sso: bool,
    pub online: bool,
}

impl From<&DeskTarget> for TargetView {
    fn from(t: &DeskTarget) -> Self {
        Self { own: t.own, sso: t.sso, online: t.online }
    }
}

/// 카탈로그를 읽기 전용 연결 트리로 바꾼다. 둘째 값은 노드 ID별 대상이다.
pub fn to_tree(c: DeskCatalog) -> (Node, BTreeMap<String, DeskTarget>) {
    let mut targets = BTreeMap::new();
    let mut children = Vec::new();
    for t in c.targets {
        let id = match (&t.device_id, t.service_id.as_str()) {
            (Some(d), "") => format!("device:{d}"),
            (_, s) => format!("service:{s}"),
        };
        let protocol = match t.method {
            DeskMethod::SumunjangRemote => Protocol::Sumunjang,
            DeskMethod::Rdp => Protocol::Rdp,
            DeskMethod::Vnc => Protocol::Vnc,
        };
        let conn = Conn { protocol, host: t.address.to_string(), port: t.port.into(), user: String::new(), key_file: String::new(), options: BTreeMap::new() };
        children.push(node(id.clone(), t.name.clone(), Kind::Session, t.description.clone(), Some(conn), vec![]));
        targets.insert(id, t);
    }
    (node("catalog".into(), "회사 제공".into(), Kind::Folder, String::new(), None, children), targets)
}

fn node(id: String, name: String, kind: Kind, note: String, conn: Option<Conn>, children: Vec<Node>) -> Node {
    Node { id, name, kind, note, color: String::new(), conn, children }
}

/// 토큰과 대상 PC의 비밀번호가 걸린 길이라 암호화된 서버(또는 이 PC 자신)에만 묻는다.
fn check_server(server: &str) -> Result<(), String> {
    let u = reqwest::Url::parse(server).map_err(|_| "서버 주소가 올바르지 않습니다".to_string())?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if u.scheme() == "https" || local {
        Ok(())
    } else {
        Err("서버가 https가 아니어서 비밀번호 없이 접속할 수 없습니다".into())
    }
}

async fn grant(server: &str, token: &str, req: &GrantRequest) -> Result<Grant, String> {
    check_server(server)?;
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build().map_err(|e| e.to_string())?;
    let url = format!("{server}{}", mesh_proto::paths::REMOTE_GRANTS);
    let r = http.post(url).bearer_auth(token).json(req).send().await.map_err(|e| format!("서버에 연결하지 못했습니다: {e}"))?;
    let status = r.status();
    if status.is_success() {
        return r.json().await.map_err(|e| format!("서버 응답 형식 오류: {e}"));
    }
    let message = r.json::<serde_json::Value>().await.ok().and_then(|v| v["message"].as_str().map(str::to_owned));
    Err(match message {
        Some(m) => m,
        None if status.as_u16() == 404 => "서버가 비밀번호 없는 접속을 지원하지 않습니다".into(),
        None => format!("서버가 허가하지 않았습니다(HTTP {status})"),
    })
}

fn explain(e: KeyLoginError) -> String {
    match e {
        KeyLoginError::NeedsPassword => NEEDS_PASSWORD.into(),
        KeyLoginError::WrongPassword => WRONG_PASSWORD.into(),
        KeyLoginError::Refused => "대상 PC가 접속을 거절했습니다. 그 PC의 설정에서 비밀번호 없는 접속과 수문장 연결 상태를 확인하세요".into(),
        KeyLoginError::Open(e) => e.to_string(),
    }
}

/// `from`(이 기기)에서 내 PC `to`의 화면을 연다. `password`는 처음 접속할 때만 쓴다.
pub async fn open(remote: &term_proto_remote::Remote, server: &str, token: &str, from: String, to: String, password: &str) -> Result<term_session::Stream, String> {
    let key = OneTimeKey::new().map_err(|e| e.to_string())?;
    let g = grant(server, token, &GrantRequest { from_device: from, to_device: to, public_key: key.public() }).await?;
    let login = KeyLogin { key: &key, host_key: &g.host_key, password };
    remote.open_with_key(&g.address.to_string(), g.port, &login).await.map_err(explain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_proto::policy::Proto;

    fn target(service: &str, device: Option<&str>, method: DeskMethod, own: bool) -> DeskTarget {
        DeskTarget {
            service_id: service.into(),
            name: "pc".into(),
            method,
            address: "100.64.0.2".parse().unwrap(),
            port: 2222,
            proto: Proto::Tcp,
            device_id: device.map(Into::into),
            device_name: "pc".into(),
            os: None,
            online: true,
            description: "메모".into(),
            own,
            sso: own,
        }
    }

    #[test]
    fn catalog_becomes_a_read_only_tree() {
        let c = DeskCatalog {
            generation: 1,
            device_id: "me".into(),
            targets: vec![target("", Some("d2"), DeskMethod::SumunjangRemote, true), target("rdp1", Some("d3"), DeskMethod::Rdp, false)],
        };
        let (root, by_id) = to_tree(c);
        let ids: Vec<_> = root.children.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["device:d2", "service:rdp1"]);
        let conn = root.children[0].conn.as_ref().unwrap();
        assert_eq!((conn.protocol, conn.host.as_str(), conn.port), (Protocol::Sumunjang, "100.64.0.2", 2222));
        assert!(by_id["device:d2"].sso && !by_id["service:rdp1"].own);
    }

    #[test]
    fn grants_are_asked_only_over_https() {
        assert!(check_server("https://hs.example.com").is_ok() && check_server("http://127.0.0.1:4000").is_ok());
        for bad in ["http://hs.example.com", "http://100.64.0.1:4000", "http://localhost.example.com", ""] {
            assert!(check_server(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_servers_reason_is_shown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            for (status, body) in [("403 Forbidden", r#"{"code":"forbidden","message":"내 장비가 아닙니다"}"#), ("404 Not Found", "")] {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = s.read(&mut [0; 4096]).await;
                let head = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                s.write_all(head.as_bytes()).await.unwrap();
            }
        });
        let req = GrantRequest { from_device: "a".into(), to_device: "b".into(), public_key: "k".into() };
        assert_eq!(grant(&server, "t", &req).await.unwrap_err(), "내 장비가 아닙니다");
        assert!(grant(&server, "t", &req).await.unwrap_err().contains("지원하지 않습니다"));
    }
}
