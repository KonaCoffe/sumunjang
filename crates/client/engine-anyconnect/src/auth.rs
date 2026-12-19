//! XML 로그인(`<config-auth>`).
//!
//! 흐름: 클라이언트가 `type="init"`을 보내면 게이트웨이가 `type="auth-request"` 양식을 준다. 클라이언트는 양식을 채운
//! `type="auth-reply"`를 보내고, 게이트웨이는 다음 양식이나 `type="complete"`(세션 토큰 또는 `webvpn` 쿠키)를 준다.
//! 단계 수는 게이트웨이가 정한다(보통 아이디·비밀번호 한 번, 2단계 인증이면 토큰 한 번 더).
//!
//! [`LoginFlow`]는 받은 문서를 보고 다음에 보낼 것을 정하는 순수 상태 기계다. 네트워크는 [`crate::engine`]이 한다.
//! 채울 수 없는 칸은 짐작하지 않고 오류로 멈춘다. 틀린 값을 게이트웨이에 보내면 계정이 잠길 수 있기 때문이다.

use crate::AcError;

pub const USER_AGENT: &str = "AnyConnect-compatible Sumunjang Agent v0.1";
/// 보내는 XML 로그인 판.
const AGGREGATE_VERSION: &str = "2";
const CLIENT_VERSION: &str = "v9.12";
/// 로그인 단계 상한. 끝나지 않는 게이트웨이에 붙잡히지 않게 한다.
const MAX_STEPS: u32 = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    pub typ: String,
    pub name: String,
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Select {
    pub name: String,
    pub label: String,
    pub options: Vec<SelectOption>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    pub action: String,
    pub inputs: Vec<Input>,
    pub selects: Vec<Select>,
}

/// 게이트웨이가 보낸 `<config-auth>` 하나.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthDoc {
    /// `init`, `auth-request`, `complete` …
    pub typ: String,
    pub auth_id: String,
    pub title: String,
    pub messages: Vec<String>,
    pub errors: Vec<String>,
    pub form: Option<Form>,
    /// `<opaque>` 원문(그대로 돌려보낸다).
    pub opaque: Vec<String>,
    pub session_token: Option<String>,
    /// SAML(SSO) 로그인을 요구하는가(`<sso-v2-login>` 등).
    pub sso: bool,
}

impl std::fmt::Debug for AuthDoc {
    // 세션 토큰은 로그에 남기지 않는다.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthDoc")
            .field("typ", &self.typ)
            .field("auth_id", &self.auth_id)
            .field("messages", &self.messages)
            .field("errors", &self.errors)
            .field("form", &self.form)
            .field("session_token", &self.session_token.as_ref().map(|_| "<숨김>"))
            .field("sso", &self.sso)
            .finish()
    }
}

fn text_of(n: roxmltree::Node) -> String {
    n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect::<String>().trim().to_string()
}

/// `<config-auth>` 문서를 읽는다. DTD는 roxmltree가 거절한다(외부 엔티티 없음).
pub fn parse_doc(xml: &str) -> Result<AuthDoc, AcError> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| AcError::NotAnyConnect(format!("XML이 아닙니다({e})")))?;
    let root = doc.root_element();
    if root.tag_name().name() != "config-auth" {
        return Err(AcError::NotAnyConnect(format!("<config-auth>가 아니라 <{}>입니다", root.tag_name().name())));
    }
    let mut out = AuthDoc { typ: root.attribute("type").unwrap_or("").to_string(), ..Default::default() };
    for n in root.descendants().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "sso-v2-login" | "sso-v2-login-final" | "sso-v2-token-cookie-name" => out.sso = true,
            _ => {}
        }
    }
    for child in root.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "auth" => {
                out.auth_id = child.attribute("id").unwrap_or("").to_string();
                for a in child.children().filter(|n| n.is_element()) {
                    match a.tag_name().name() {
                        "title" => out.title = text_of(a),
                        "message" => out.messages.push(text_of(a)),
                        "error" => {
                            let t = text_of(a);
                            if !t.is_empty() {
                                out.errors.push(t);
                            }
                        }
                        "form" => out.form = Some(parse_form(a)),
                        _ => {}
                    }
                }
                // 일부 게이트웨이는 SSO 양식을 `<auth id="…" type="sso">`로 알린다.
                if child.attribute("type") == Some("sso") {
                    out.sso = true;
                }
            }
            "opaque" => {
                let r = child.range();
                out.opaque.push(xml[r].to_string());
            }
            "session-token" => {
                let t = text_of(child);
                if !t.is_empty() {
                    out.session_token = Some(t);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parse_form(n: roxmltree::Node) -> Form {
    let mut f = Form { action: n.attribute("action").unwrap_or("").to_string(), ..Default::default() };
    for c in n.children().filter(|n| n.is_element()) {
        match c.tag_name().name() {
            "input" => f.inputs.push(Input {
                typ: c.attribute("type").unwrap_or("text").to_ascii_lowercase(),
                name: c.attribute("name").unwrap_or("").to_string(),
                value: c.attribute("value").unwrap_or("").to_string(),
                label: c.attribute("label").unwrap_or("").to_string(),
            }),
            "select" => f.selects.push(Select {
                name: c.attribute("name").unwrap_or("").to_string(),
                label: c.attribute("label").unwrap_or("").to_string(),
                options: c
                    .children()
                    .filter(|o| o.has_tag_name("option"))
                    .map(|o| {
                        let text = text_of(o);
                        SelectOption { value: o.attribute("value").map(str::to_string).unwrap_or_else(|| text.clone()), text }
                    })
                    .collect(),
            }),
            _ => {}
        }
    }
    f
}

/// XML 텍스트·속성 값 이스케이프.
pub fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// XML 이름으로 쓸 수 있는 양식 칸 이름만 받는다(게이트웨이가 준 이름을 그대로 요소 이름으로 쓰므로).
fn safe_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// 로그인에 쓰는 값. 비밀번호와 토큰은 로그에 남기지 않는다.
#[derive(Clone, Default)]
pub struct Credentials {
    /// 로그인을 시작할 주소(`https://host:port/path`).
    pub group_access: String,
    pub group: Option<String>,
    pub username: String,
    pub password: String,
    /// 2단계 토큰(한 번 쓰고 버린다).
    pub token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("group_access", &self.group_access)
            .field("group", &self.group)
            .field("username", &self.username)
            .field("password", &"<숨김>")
            .field("token", &self.token.as_ref().map(|_| "<숨김>"))
            .finish()
    }
}

fn header(typ: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="{typ}" aggregate-auth-version="{AGGREGATE_VERSION}"><version who="vpn">{CLIENT_VERSION}</version><device-id>{}</device-id>"#,
        device_id()
    )
}

fn device_id() -> &'static str {
    if cfg!(windows) {
        "win"
    } else if cfg!(target_os = "macos") {
        "mac-intel"
    } else {
        "linux-64"
    }
}

/// 첫 요청.
pub fn init_request(c: &Credentials) -> String {
    let mut s = header("init");
    if let Some(g) = c.group.as_deref().filter(|g| !g.is_empty()) {
        s.push_str(&format!("<group-select>{}</group-select>", xml_escape(g)));
    }
    s.push_str(&format!("<group-access>{}</group-access></config-auth>", xml_escape(&c.group_access)));
    s
}

/// 다음에 할 일.
#[derive(Clone, PartialEq, Eq)]
pub enum Next {
    /// 이 본문을 `action`(비면 시작 주소)으로 보낸다.
    Post { action: String, body: String },
    /// 로그인 끝. 세션 토큰(없으면 `webvpn` 쿠키를 쓴다).
    Done { session_token: Option<String> },
}

impl std::fmt::Debug for Next {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Next::Post { action, .. } => write!(f, "Post({action:?})"),
            Next::Done { .. } => write!(f, "Done"),
        }
    }
}

/// 받은 양식을 보고 다음을 정한다.
pub struct LoginFlow {
    creds: Credentials,
    steps: u32,
    /// 비밀번호를 보낸 단계의 `auth id`.
    password_sent_at: Option<String>,
    token_sent: bool,
}

/// 비밀번호 칸이 진짜 비밀번호인지, 2단계 토큰인지.
fn is_second_factor_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("secondary_password") || matches!(n.as_str(), "answer" | "otp" | "token" | "passcode" | "verification_code")
}

fn joined_message(doc: &AuthDoc) -> String {
    let parts: Vec<&str> = doc.errors.iter().chain(doc.messages.iter()).map(String::as_str).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" (게이트웨이: {})", parts.join(" / "))
    }
}

impl LoginFlow {
    pub fn new(creds: Credentials) -> Self {
        Self { creds, steps: 0, password_sent_at: None, token_sent: false }
    }

    pub fn init_body(&self) -> String {
        init_request(&self.creds)
    }

    pub fn next(&mut self, doc: &AuthDoc) -> Result<Next, AcError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(AcError::LoginLoop);
        }
        if doc.typ == "complete" || doc.auth_id == "success" {
            return Ok(Next::Done { session_token: doc.session_token.clone() });
        }
        if doc.sso {
            return Err(AcError::SamlUnsupported);
        }
        if !doc.typ.is_empty() && doc.typ != "auth-request" {
            return Err(AcError::NotAnyConnect(format!("알 수 없는 응답 종류 {:?}", doc.typ)));
        }
        let Some(form) = &doc.form else {
            if doc.errors.is_empty() {
                return Err(AcError::NotAnyConnect("양식이 없는 auth-request".into()));
            }
            return Err(AcError::AuthRefused(joined_message(doc)));
        };

        let mut fields = String::new();
        let mut group_select: Option<String> = None;
        let mut sends_password = false;
        let mut sends_token = false;
        for s in &form.selects {
            if !safe_name(&s.name) {
                return Err(AcError::NotAnyConnect(format!("쓸 수 없는 칸 이름 {:?}", s.name)));
            }
            if s.name != "group_list" {
                return Err(AcError::MoreInput(format!("선택 칸 {}", s.name)));
            }
            let names = || s.options.iter().map(|o| o.text.clone()).collect::<Vec<_>>().join(", ");
            let chosen = match self.creds.group.as_deref().filter(|g| !g.is_empty()) {
                Some(g) => s
                    .options
                    .iter()
                    .find(|o| o.value.eq_ignore_ascii_case(g) || o.text.eq_ignore_ascii_case(g))
                    .ok_or_else(|| AcError::GroupRequired(names()))?,
                None if s.options.len() == 1 => &s.options[0],
                None => return Err(AcError::GroupRequired(names())),
            };
            fields.push_str(&format!("<group_list>{}</group_list>", xml_escape(&chosen.value)));
            group_select = Some(chosen.value.clone());
        }
        for i in &form.inputs {
            match i.typ.as_str() {
                "submit" | "button" | "reset" => continue,
                _ => {}
            }
            if !safe_name(&i.name) {
                return Err(AcError::NotAnyConnect(format!("쓸 수 없는 칸 이름 {:?}", i.name)));
            }
            match i.typ.as_str() {
                "hidden" => fields.push_str(&format!("<{0}>{1}</{0}>", i.name, xml_escape(&i.value))),
                "password" => {
                    let second = is_second_factor_name(&i.name);
                    if !second && self.password_sent_at.is_none() {
                        fields.push_str(&format!("<{0}>{1}</{0}>", i.name, xml_escape(&self.creds.password)));
                        sends_password = true;
                        continue;
                    }
                    // 비밀번호를 이미 보냈는데 같은 양식이 오류와 함께 다시 오면 거절이다.
                    if !second && (!doc.errors.is_empty() || self.password_sent_at.as_deref() == Some(doc.auth_id.as_str())) {
                        return Err(AcError::AuthRefused(joined_message(doc)));
                    }
                    if self.token_sent {
                        return Err(AcError::AuthRefused(joined_message(doc)));
                    }
                    let Some(tok) = self.creds.token.as_deref().filter(|t| !t.is_empty()) else {
                        return Err(AcError::NeedToken(joined_message(doc)));
                    };
                    fields.push_str(&format!("<{0}>{1}</{0}>", i.name, xml_escape(tok)));
                    sends_token = true;
                }
                _ => {
                    let n = i.name.to_ascii_lowercase();
                    if matches!(n.as_str(), "username" | "user" | "secondary_username") {
                        fields.push_str(&format!("<{0}>{1}</{0}>", i.name, xml_escape(&self.creds.username)));
                    } else {
                        return Err(AcError::MoreInput(if i.label.is_empty() { i.name.clone() } else { format!("{} \"{}\"", i.name, i.label) }));
                    }
                }
            }
        }
        if sends_password {
            self.password_sent_at = Some(doc.auth_id.clone());
        }
        if sends_token {
            self.token_sent = true;
            // 토큰은 한 번만 쓴다.
            self.creds.token = None;
        }
        let mut body = header("auth-reply");
        for o in &doc.opaque {
            body.push_str(o);
        }
        if let Some(g) = group_select {
            body.push_str(&format!("<group-select>{}</group-select>", xml_escape(&g)));
        }
        body.push_str(&format!("<auth>{fields}</auth></config-auth>"));
        Ok(Next::Post { action: form.action.clone(), body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(group: Option<&str>, token: Option<&str>) -> Credentials {
        Credentials {
            group_access: "https://vpn.example:443/".into(),
            group: group.map(str::to_string),
            username: "alice".into(),
            password: "p<&>w".into(),
            token: token.map(str::to_string),
        }
    }

    const MAIN: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>Staff</tunnel-group><config-hash>123</config-hash></opaque>
<auth id="main"><title>Login</title><message>Please enter your username and password.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
<input type="hidden" name="csrf" value="a&amp;b" />
<select name="group_list" label="GROUP:"><option value="staff">Staff</option><option>Partners</option></select>
<input type="submit" name="Login" value="Login" />
</form></auth></config-auth>"#;

    #[test]
    fn parses_form_and_answers_with_escaped_values() {
        let d = parse_doc(MAIN).unwrap();
        assert_eq!((d.typ.as_str(), d.auth_id.as_str()), ("auth-request", "main"));
        let f = d.form.as_ref().unwrap();
        assert_eq!(f.action, "/auth");
        assert_eq!(f.inputs.len(), 4);
        assert_eq!(f.inputs[2].value, "a&b");
        assert_eq!(f.selects[0].options[1], SelectOption { value: "Partners".into(), text: "Partners".into() });
        assert_eq!(d.opaque.len(), 1);

        let mut flow = LoginFlow::new(creds(Some("STAFF"), None));
        let Next::Post { action, body } = flow.next(&d).unwrap() else { panic!() };
        assert_eq!(action, "/auth");
        assert!(body.contains(r#"type="auth-reply""#));
        assert!(body.contains("<username>alice</username>"));
        assert!(body.contains("<password>p&lt;&amp;&gt;w</password>"), "{body}");
        assert!(body.contains("<csrf>a&amp;b</csrf>"));
        assert!(body.contains("<group_list>staff</group_list>"));
        assert!(body.contains("<group-select>staff</group-select>"));
        assert!(body.contains(r#"<opaque is-for="sg"><tunnel-group>Staff</tunnel-group>"#), "opaque는 그대로 돌려보낸다");
        assert!(!body.contains("Login</"), "submit은 보내지 않는다");
        // 보낸 본문은 다시 읽을 수 있는 XML이다.
        roxmltree::Document::parse(&body).unwrap();
    }

    #[test]
    fn init_request_has_group_access_and_select() {
        let b = init_request(&creds(Some("a<b"), None));
        let d = roxmltree::Document::parse(&b).unwrap();
        let r = d.root_element();
        assert_eq!(r.attribute("type"), Some("init"));
        assert_eq!(r.children().find(|n| n.has_tag_name("group-select")).unwrap().text(), Some("a<b"));
        assert_eq!(r.children().find(|n| n.has_tag_name("group-access")).unwrap().text(), Some("https://vpn.example:443/"));
    }

    #[test]
    fn group_selection_rules() {
        let d = parse_doc(MAIN).unwrap();
        assert!(matches!(LoginFlow::new(creds(None, None)).next(&d), Err(AcError::GroupRequired(s)) if s == "Staff, Partners"));
        assert!(matches!(LoginFlow::new(creds(Some("nope"), None)).next(&d), Err(AcError::GroupRequired(_))));
        let one = MAIN.replace("<option>Partners</option>", "");
        let Next::Post { body, .. } = LoginFlow::new(creds(None, None)).next(&parse_doc(&one).unwrap()).unwrap() else { panic!() };
        assert!(body.contains("<group_list>staff</group_list>"), "선택지가 하나면 그것을 고른다");
    }

    #[test]
    fn second_factor_and_refusals() {
        let second = r#"<config-auth type="auth-request"><auth id="challenge"><message>Enter the code from your token</message>
<form action="/auth"><input type="password" name="answer" label="Code:"/></form></auth></config-auth>"#;
        let complete = r#"<config-auth type="complete"><auth id="success"/><session-token>TOK</session-token></config-auth>"#;
        let d1 = parse_doc(MAIN).unwrap();
        let d2 = parse_doc(second).unwrap();

        // 토큰을 줬으면 두 번째 양식에 채우고 끝난다.
        let mut f = LoginFlow::new(creds(Some("staff"), Some("123456")));
        f.next(&d1).unwrap();
        let Next::Post { body, .. } = f.next(&d2).unwrap() else { panic!() };
        assert!(body.contains("<answer>123456</answer>"));
        assert!(!body.contains("p&lt;"), "두 번째 단계에 비밀번호를 다시 보내지 않는다");
        assert_eq!(f.next(&parse_doc(complete).unwrap()).unwrap(), Next::Done { session_token: Some("TOK".into()) });

        // 토큰이 없으면 짐작하지 않고 멈춘다(게이트웨이 안내문을 보여준다).
        let mut f = LoginFlow::new(creds(Some("staff"), None));
        f.next(&d1).unwrap();
        let e = f.next(&d2).unwrap_err();
        assert!(matches!(&e, AcError::NeedToken(m) if m.contains("Enter the code")), "{e}");
        assert!(e.is_fatal());

        // 토큰을 보낸 뒤 또 물으면 거절.
        let mut f = LoginFlow::new(creds(Some("staff"), Some("1")));
        f.next(&d1).unwrap();
        f.next(&d2).unwrap();
        assert!(matches!(f.next(&d2), Err(AcError::AuthRefused(_))));

        // 비밀번호를 보낸 뒤 같은 양식이 오류와 함께 오면 거절(다시 보내지 않는다).
        let again = MAIN.replace("<title>Login</title>", "<title>Login</title><error>Login failed.</error>");
        let mut f = LoginFlow::new(creds(Some("staff"), None));
        f.next(&d1).unwrap();
        let e = f.next(&parse_doc(&again).unwrap()).unwrap_err();
        assert!(matches!(&e, AcError::AuthRefused(m) if m.contains("Login failed.")), "{e}");
        // 같은 auth id로 다시 묻는 것도 거절.
        let mut f = LoginFlow::new(creds(Some("staff"), None));
        f.next(&d1).unwrap();
        assert!(matches!(f.next(&d1), Err(AcError::AuthRefused(_))));

        // 한 양식에 비밀번호와 secondary_password가 함께 있는 경우.
        let both = r#"<config-auth type="auth-request"><auth id="main"><form><input type="text" name="username"/><input type="password" name="password"/><input type="password" name="secondary_password"/></form></auth></config-auth>"#;
        let Next::Post { body, .. } = LoginFlow::new(creds(None, Some("777"))).next(&parse_doc(both).unwrap()).unwrap() else { panic!() };
        assert!(body.contains("<password>p&lt;&amp;&gt;w</password><secondary_password>777</secondary_password>"), "{body}");
    }

    #[test]
    fn unsupported_and_hostile_documents() {
        let sso = r#"<config-auth type="auth-request"><auth id="main"><sso-v2-login>https://idp.example/</sso-v2-login><form/></auth></config-auth>"#;
        assert_eq!(LoginFlow::new(creds(None, None)).next(&parse_doc(sso).unwrap()), Err(AcError::SamlUnsupported));
        let extra = r#"<config-auth type="auth-request"><auth id="main"><form><input type="text" name="pin" label="PIN"/></form></auth></config-auth>"#;
        assert!(matches!(LoginFlow::new(creds(None, None)).next(&parse_doc(extra).unwrap()), Err(AcError::MoreInput(_))));
        let bad_name = r#"<config-auth type="auth-request"><auth id="main"><form><input type="hidden" name="a&gt;&lt;x" value="1"/></form></auth></config-auth>"#;
        assert!(matches!(LoginFlow::new(creds(None, None)).next(&parse_doc(bad_name).unwrap()), Err(AcError::NotAnyConnect(_))));
        assert!(parse_doc("<html><body>hi</body></html>").is_err());
        assert!(parse_doc("not xml").is_err());
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><config-auth type="auth-request">&e;</config-auth>"#;
        assert!(parse_doc(xxe).is_err(), "DTD·외부 엔티티는 받지 않는다");
        let refused = r#"<config-auth type="auth-request"><auth id="main"><error>Access denied</error></auth></config-auth>"#;
        assert!(matches!(LoginFlow::new(creds(None, None)).next(&parse_doc(refused).unwrap()), Err(AcError::AuthRefused(m)) if m.contains("Access denied")));
        // 끝나지 않는 게이트웨이.
        let hidden = r#"<config-auth type="auth-request"><auth id="s"><form><input type="hidden" name="x" value="1"/></form></auth></config-auth>"#;
        let d = parse_doc(hidden).unwrap();
        let mut f = LoginFlow::new(creds(None, None));
        let r: Vec<_> = (0..10).map(|_| f.next(&d)).collect();
        assert_eq!(r.last().unwrap(), &Err(AcError::LoginLoop));
    }

    #[test]
    fn secrets_do_not_leak_into_debug() {
        let c = creds(None, Some("999"));
        let s = format!("{c:?}");
        assert!(!s.contains("p<&>w") && !s.contains("999"), "{s}");
        let d = parse_doc(r#"<config-auth type="complete"><session-token>SECRET</session-token></config-auth>"#).unwrap();
        assert!(!format!("{d:?}").contains("SECRET"));
    }
}
