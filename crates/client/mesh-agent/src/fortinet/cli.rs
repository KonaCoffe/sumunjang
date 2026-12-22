//! `mesh-agent ctl forti ...` 명령줄.
//!
//! ```text
//! forti list
//! forti import <이름> --host <게이트웨이> --user <아이디> [--port 443] [--realm <realm>]
//!       [--cert-sha256 <AB:CD:..>] [--route <CIDR>]... [--dns-domain <도메인>]... [--dns-server <IPv4>]...
//!       [--no-gateway-routes] [--keepalive <초>] [--password-stdin]
//! forti connect <이름> [--otp <토큰> | --otp -]
//! forti disconnect|remove <이름>
//! forti auto <이름> on|off            (서비스가 시작될 때 자동 연결)
//! ```
//! 비밀번호는 명령줄 인자로 받지 않는다(프로세스 목록·셸 기록에 남는다). `--password-stdin`으로 표준 입력에서 한 줄 읽는다.

use super::{FortiSettings, Secret};
use crate::ipc::Request;
use engine_fortinet::RouteOptions;
use std::io::BufRead;

fn read_stdin_line() -> anyhow::Result<String> {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

pub fn parse(args: &[String]) -> anyhow::Result<Request> {
    let name = || args.get(1).cloned().ok_or_else(|| anyhow::anyhow!("이름이 필요합니다"));
    Ok(match args.first().map(String::as_str) {
        Some("list") => Request::FortiList,
        Some("disconnect") => Request::FortiDisconnect { name: name()? },
        Some("remove") => Request::FortiRemove { name: name()? },
        Some("auto") => Request::FortiSetAuto { name: name()?, enabled: crate::agent::vpn_auto::parse_on_off(args.get(2))? },
        Some("connect") => {
            let name = name()?;
            let otp = match (args.get(2).map(String::as_str), args.get(3).map(String::as_str)) {
                (None, _) => None,
                (Some("--otp"), Some("-")) => Some(Secret(read_stdin_line()?)),
                (Some("--otp"), Some(code)) => Some(Secret(code.to_string())),
                (Some(other), _) => anyhow::bail!("모르는 선택: {other}"),
            };
            Request::FortiConnect { name, otp }
        }
        Some("import") => {
            let name = name()?;
            let (settings, password_stdin) = parse_import(&args[2..])?;
            let password = if password_stdin { Some(Secret(read_stdin_line()?)) } else { None };
            Request::FortiImport { name, settings, password }
        }
        _ => anyhow::bail!("forti <list|import|connect|disconnect|remove|auto> ..."),
    })
}

fn parse_import(args: &[String]) -> anyhow::Result<(FortiSettings, bool)> {
    let mut s = FortiSettings {
        host: String::new(),
        port: 443,
        username: String::new(),
        realm: String::new(),
        server_cert_sha256: None,
        options: RouteOptions::default(),
        keepalive_secs: None,
    };
    let mut password_stdin = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| anyhow::anyhow!("{a} 뒤에 값이 필요합니다"));
        match a.as_str() {
            "--host" => s.host = val()?,
            "--port" => s.port = val()?.parse()?,
            "--user" => s.username = val()?,
            "--realm" => s.realm = val()?,
            "--cert-sha256" => s.server_cert_sha256 = Some(val()?),
            "--route" => s.options.routes.push(val()?.parse()?),
            "--dns-domain" => s.options.dns_domains.push(val()?),
            "--dns-server" => s.options.dns_servers.push(val()?.parse()?),
            "--no-gateway-routes" => s.options.use_gateway_routes = false,
            "--keepalive" => s.keepalive_secs = Some(val()?.parse()?),
            "--password-stdin" => password_stdin = true,
            "--password" => anyhow::bail!("비밀번호는 명령줄로 받지 않습니다. --password-stdin을 쓰세요"),
            other => anyhow::bail!("모르는 선택: {other}"),
        }
    }
    if s.host.is_empty() || s.username.is_empty() {
        anyhow::bail!("--host와 --user가 필요합니다");
    }
    Ok((s, password_stdin))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parse_commands() {
        assert_eq!(parse(&v("list")).unwrap(), Request::FortiList);
        assert_eq!(parse(&v("connect office --otp 123456")).unwrap(), Request::FortiConnect { name: "office".into(), otp: Some(Secret("123456".into())) });
        assert_eq!(parse(&v("connect office")).unwrap(), Request::FortiConnect { name: "office".into(), otp: None });
        assert_eq!(parse(&v("remove office")).unwrap(), Request::FortiRemove { name: "office".into() });
        let Request::FortiImport { name, settings, password } =
            parse(&v("import office --host vpn.example.com --user alice --port 10443 --route 10.0.0.0/8 --dns-domain corp.example --no-gateway-routes")).unwrap()
        else {
            panic!()
        };
        assert_eq!((name.as_str(), settings.port, password), ("office", 10443, None));
        assert!(!settings.options.use_gateway_routes);
        assert_eq!(settings.options.dns_domains, vec!["corp.example"]);
        assert!(parse(&v("import office --host h --user u --password x")).is_err());
        assert!(parse(&v("import office --user u")).is_err());
        assert!(parse(&v("connect")).is_err());
        assert_eq!(parse(&v("auto office on")).unwrap(), Request::FortiSetAuto { name: "office".into(), enabled: true });
        assert!(parse(&v("auto office")).is_err());
    }

    #[test]
    fn ipc_json_shape() {
        use serde_json::json;
        let r: Request = serde_json::from_value(json!({"cmd": "forti_import", "name": "office", "password": "pw",
            "settings": {"host": "vpn.example.com", "username": "alice", "server_cert_sha256": "AB:CD"}}))
        .unwrap();
        let Request::FortiImport { settings, password, .. } = &r else { panic!() };
        assert_eq!((settings.port, settings.realm.as_str(), settings.options.use_gateway_routes), (443, "", true));
        assert_eq!(password.as_ref().unwrap().0, "pw");
        assert!(!format!("{r:?}").contains("\"pw\""), "Debug에 비밀번호가 없다");
        assert_eq!(r.name(), "forti_import");
        assert_eq!(serde_json::to_value(Request::FortiConnect { name: "a".into(), otp: None }).unwrap(), json!({"cmd": "forti_connect", "name": "a"}));
        assert_eq!(serde_json::to_value(Request::FortiList).unwrap(), json!({"cmd": "forti_list"}));
        let auto = Request::FortiSetAuto { name: "a".into(), enabled: false };
        assert_eq!(serde_json::to_value(&auto).unwrap(), json!({"cmd": "forti_set_auto", "name": "a", "enabled": false}));
        assert_eq!(auto.required_role(), crate::ipc::Role::Operator);
        assert_eq!(Request::FortiList.required_role(), crate::ipc::Role::Viewer);
        assert_eq!(Request::FortiConnect { name: "a".into(), otp: None }.required_role(), crate::ipc::Role::Operator);
    }
}
