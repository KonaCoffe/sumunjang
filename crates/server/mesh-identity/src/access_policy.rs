//! Conditional access: network / time-of-day / scope restrictions evaluated after the credentials are known
//! to be valid. See `access_policies[]` in the config reference.

use super::*;
use mesh_common::AccessPolicy;
use std::net::IpAddr;

/// What is being requested.
pub(crate) struct AccessContext<'a> {
    pub username: &'a str,
    pub roles: &'a [String],
    /// `client_id` or SAML entityID (`None` for a bare master-session login)
    pub app: Option<&'a str>,
    pub ip: &'a str,
    pub now: chrono::DateTime<Utc>,
}

/// `Ok(())` or the name of the first violated policy.
pub(crate) fn evaluate(policies: &[AccessPolicy], ctx: &AccessContext) -> Result<(), String> {
    for p in policies.iter().filter(|p| p.enabled) {
        if !in_scope(p, ctx) {
            continue;
        }
        if violates(p, ctx) {
            return Err(p.name.clone());
        }
    }
    Ok(())
}

fn has_role(user_roles: &[String], wanted: &[String]) -> bool {
    user_roles.iter().any(|r| wanted.iter().any(|w| w.eq_ignore_ascii_case(r)))
}

fn in_scope(p: &AccessPolicy, ctx: &AccessContext) -> bool {
    if has_role(ctx.roles, &p.exempt_roles) {
        return false;
    }
    if !p.apps.is_empty() {
        match ctx.app {
            Some(app) if p.apps.iter().any(|a| a == "*" || a.eq_ignore_ascii_case(app)) => {}
            _ => return false,
        }
    }
    if p.roles.is_empty() && p.usernames.is_empty() {
        return true;
    }
    has_role(ctx.roles, &p.roles) || p.usernames.iter().any(|u| u.eq_ignore_ascii_case(ctx.username))
}

fn violates(p: &AccessPolicy, ctx: &AccessContext) -> bool {
    let ip: Option<IpAddr> = ctx.ip.trim().parse().ok();
    if !p.ip_allow.is_empty() && !ip.map(|ip| p.ip_allow.iter().any(|c| ip_matches(c, ip))).unwrap_or(false) {
        return true;
    }
    if !p.ip_deny.is_empty() {
        // An address we cannot parse can never be shown to be outside the deny list: fail closed.
        match ip {
            Some(ip) if !p.ip_deny.iter().any(|c| ip_matches(c, ip)) => {}
            _ => return true,
        }
    }
    !time_allowed(p, ctx.now)
}

fn time_allowed(p: &AccessPolicy, now_utc: chrono::DateTime<Utc>) -> bool {
    use chrono::{Datelike, Timelike};
    let local = now_utc + chrono::Duration::minutes(p.utc_offset_minutes as i64);
    if !p.allowed_days.is_empty() && !p.allowed_days.contains(&(local.weekday().number_from_monday() as u8)) {
        return false;
    }
    let (start, end) = (parse_hhmm(&p.allowed_start), parse_hhmm(&p.allowed_end));
    match (start, end) {
        (Some(s), Some(e)) => {
            let m = local.hour() * 60 + local.minute();
            if s <= e { m >= s && m < e } else { m >= s || m < e }
        }
        (None, None) => true,
        _ => false, // half-configured window: fail closed
    }
}

fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// `addr` is a single IP or a CIDR (`10.0.0.0/8`, `fd00::/8`).
pub(crate) fn ip_matches(rule: &str, ip: IpAddr) -> bool {
    let rule = rule.trim();
    let (net, bits) = match rule.split_once('/') {
        Some((n, b)) => match (n.parse::<IpAddr>(), b.parse::<u32>()) {
            (Ok(n), Ok(b)) => (n, Some(b)),
            _ => return false,
        },
        None => match rule.parse::<IpAddr>() {
            Ok(n) => (n, None),
            Err(_) => return false,
        },
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits = bits.unwrap_or(32);
            bits <= 32 && mask_eq(u32::from(n) as u128, u32::from(i) as u128, bits, 32)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits = bits.unwrap_or(128);
            bits <= 128 && mask_eq(u128::from(n), u128::from(i), bits, 128)
        }
        // IPv4-mapped IPv6 clients (::ffff:a.b.c.d) match IPv4 rules
        (IpAddr::V4(_), IpAddr::V6(i)) => i.to_ipv4_mapped().map(|v4| ip_matches(rule, IpAddr::V4(v4))).unwrap_or(false),
        _ => false,
    }
}

fn mask_eq(a: u128, b: u128, bits: u32, width: u32) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = width - bits;
    (a >> shift) == (b >> shift)
}

/// Config validation: every IP rule must parse, times must be `HH:MM`, days 1..=7.
pub(crate) fn validate_policies(policies: &[AccessPolicy]) -> Result<(), String> {
    for p in policies {
        if p.name.trim().is_empty() {
            return Err("access_policies: name이 비어 있습니다.".to_string());
        }
        for rule in p.ip_allow.iter().chain(p.ip_deny.iter()) {
            let ok = match rule.trim().split_once('/') {
                Some((n, b)) => n.parse::<IpAddr>().ok().zip(b.parse::<u32>().ok()).map(|(n, b)| b <= if n.is_ipv4() { 32 } else { 128 }).unwrap_or(false),
                None => rule.trim().parse::<IpAddr>().is_ok(),
            };
            if !ok {
                return Err(format!("access_policies['{}']: 잘못된 IP/CIDR '{}'", p.name, rule));
            }
        }
        let (s, e) = (!p.allowed_start.trim().is_empty(), !p.allowed_end.trim().is_empty());
        if s != e || (s && (parse_hhmm(&p.allowed_start).is_none() || parse_hhmm(&p.allowed_end).is_none())) {
            return Err(format!("access_policies['{}']: allowed_start/allowed_end는 둘 다 HH:MM 형식이어야 합니다.", p.name));
        }
        if p.allowed_days.iter().any(|d| !(1..=7).contains(d)) {
            return Err(format!("access_policies['{}']: allowed_days는 1(월)~7(일)이어야 합니다.", p.name));
        }
    }
    Ok(())
}

/// Applies the configured policies; on denial audits it and returns the 403 response.
pub(crate) fn enforce(state: &AppState, user: &UserInfo, app: Option<&str>, ip: &str) -> Result<(), Response> {
    let policies = state.db.current_config().access_policies;
    if policies.is_empty() {
        return Ok(());
    }
    let ctx = AccessContext { username: &user.username, roles: &user.roles, app, ip, now: Utc::now() };
    match evaluate(&policies, &ctx) {
        Ok(()) => Ok(()),
        Err(policy) => {
            state.db.log_audit(
                "ACCESS_POLICY_DENIED",
                &user.username,
                app.unwrap_or("-"),
                &format!("policy='{}' ip={}", policy, ip),
            );
            Err(oauth_error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "현재 접속 환경(네트워크/시간)에서는 이 서비스를 이용할 수 없습니다.",
            ))
        }
    }
}

/// Same as [`enforce`] for flows that only know the user's `sub` (authorize / SSO-code issuance).
pub(crate) async fn enforce_sub(state: &AppState, user_sub: &str, app: Option<&str>, ip: &str) -> Result<(), Response> {
    if state.db.current_config().access_policies.is_empty() {
        return Ok(());
    }
    match resolve_user(state, user_sub).await {
        Ok(user) => enforce(state, &user, app, ip),
        // Unknown user: nothing to evaluate here; the later token exchange fails on its own.
        Err(_) => Ok(()),
    }
}

#[derive(Deserialize)]
pub(crate) struct AccessSimulation {
    username: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    app: Option<String>,
    ip: String,
    /// RFC 3339 time to simulate (default: now)
    at: Option<String>,
}

/// `POST /api/admin/test/access` — dry-run of the policies for a made-up request.
pub(crate) async fn test_access_handler(State(state): State<Arc<AppState>>, Json(req): Json<AccessSimulation>) -> Response {
    let policies = state.db.current_config().access_policies;
    let now = req
        .at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let ctx = AccessContext {
        username: req.username.as_deref().unwrap_or(""),
        roles: &req.roles,
        app: req.app.as_deref(),
        ip: &req.ip,
        now,
    };
    let verdict = evaluate(&policies, &ctx);
    (
        StatusCode::OK,
        Json(json!({ "allowed": verdict.is_ok(), "violated_policy": verdict.err(), "evaluated_at": now.to_rfc3339() })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(name: &str) -> AccessPolicy {
        AccessPolicy {
            name: name.into(),
            enabled: true,
            apps: vec![],
            roles: vec![],
            usernames: vec![],
            exempt_roles: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            allowed_days: vec![],
            allowed_start: String::new(),
            allowed_end: String::new(),
            utc_offset_minutes: 0,
        }
    }

    fn ctx<'a>(roles: &'a [String], ip: &'a str, now: &str) -> AccessContext<'a> {
        AccessContext {
            username: "jane",
            roles,
            app: Some("erp"),
            ip,
            now: chrono::DateTime::parse_from_rfc3339(now).unwrap().with_timezone(&Utc),
        }
    }

    #[test]
    fn cidr_matching() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(ip_matches("10.0.0.0/8", ip("10.200.1.1")));
        assert!(!ip_matches("10.0.0.0/8", ip("11.0.0.1")));
        assert!(ip_matches("192.168.1.5", ip("192.168.1.5")));
        assert!(!ip_matches("192.168.1.5", ip("192.168.1.6")));
        assert!(ip_matches("0.0.0.0/0", ip("8.8.8.8")));
        assert!(ip_matches("fd00::/8", ip("fd12::1")));
        assert!(!ip_matches("fd00::/8", ip("2001::1")));
        assert!(ip_matches("10.0.0.0/8", ip("::ffff:10.1.2.3")));
        assert!(!ip_matches("10.0.0.0/33", ip("10.0.0.1")));
        assert!(!ip_matches("garbage", ip("10.0.0.1")));
    }

    #[test]
    fn ip_allow_and_deny() {
        let mut p = policy("office-only");
        p.ip_allow = vec!["10.0.0.0/8".into(), "203.0.113.7".into()];
        let roles = vec!["USER".to_string()];
        assert!(evaluate(&[p.clone()], &ctx(&roles, "10.1.1.1", "2026-01-05T10:00:00Z")).is_ok());
        assert_eq!(evaluate(&[p.clone()], &ctx(&roles, "8.8.8.8", "2026-01-05T10:00:00Z")), Err("office-only".into()));
        assert!(evaluate(&[p.clone()], &ctx(&roles, "not-an-ip", "2026-01-05T10:00:00Z")).is_err(), "unknown IP fails closed");
        let mut d = policy("block-tor");
        d.ip_deny = vec!["198.51.100.0/24".into()];
        assert!(evaluate(&[d.clone()], &ctx(&roles, "198.51.100.9", "2026-01-05T10:00:00Z")).is_err());
        assert!(evaluate(&[d.clone()], &ctx(&roles, "198.51.101.9", "2026-01-05T10:00:00Z")).is_ok());
        assert!(evaluate(&[d], &ctx(&roles, "garbage", "2026-01-05T10:00:00Z")).is_err(), "unparsable IP must not skip the deny list");
    }

    #[test]
    fn time_windows_and_days() {
        let mut p = policy("office-hours");
        p.allowed_days = vec![1, 2, 3, 4, 5];
        p.allowed_start = "09:00".into();
        p.allowed_end = "18:00".into();
        p.utc_offset_minutes = 540; // KST
        let r = vec![];
        // 2026-01-05 is a Monday. 02:00Z = 11:00 KST
        assert!(evaluate(&[p.clone()], &ctx(&r, "1.1.1.1", "2026-01-05T02:00:00Z")).is_ok());
        // 10:00Z = 19:00 KST -> after hours
        assert!(evaluate(&[p.clone()], &ctx(&r, "1.1.1.1", "2026-01-05T10:00:00Z")).is_err());
        // Saturday 2026-01-10 02:00Z
        assert!(evaluate(&[p.clone()], &ctx(&r, "1.1.1.1", "2026-01-10T02:00:00Z")).is_err());
        // overnight window 22:00-06:00
        p.allowed_days.clear();
        p.allowed_start = "22:00".into();
        p.allowed_end = "06:00".into();
        p.utc_offset_minutes = 0;
        assert!(evaluate(&[p.clone()], &ctx(&r, "1.1.1.1", "2026-01-05T23:30:00Z")).is_ok());
        assert!(evaluate(&[p.clone()], &ctx(&r, "1.1.1.1", "2026-01-05T05:59:00Z")).is_ok());
        assert!(evaluate(&[p], &ctx(&r, "1.1.1.1", "2026-01-05T12:00:00Z")).is_err());
    }

    #[test]
    fn scope_and_exemptions() {
        let mut p = policy("admins-from-office");
        p.roles = vec!["ADMIN".into()];
        p.apps = vec!["erp".into()];
        p.ip_allow = vec!["10.0.0.0/8".into()];
        let (admin, user) = (vec!["ADMIN".to_string()], vec!["USER".to_string()]);
        assert!(evaluate(&[p.clone()], &ctx(&admin, "8.8.8.8", "2026-01-05T10:00:00Z")).is_err());
        assert!(evaluate(&[p.clone()], &ctx(&user, "8.8.8.8", "2026-01-05T10:00:00Z")).is_ok(), "other roles out of scope");
        let mut other_app = ctx(&admin, "8.8.8.8", "2026-01-05T10:00:00Z");
        other_app.app = Some("hr");
        assert!(evaluate(&[p.clone()], &other_app).is_ok(), "other app out of scope");
        let mut by_name = p.clone();
        by_name.roles.clear();
        by_name.usernames = vec!["JANE".into()];
        assert!(evaluate(&[by_name], &ctx(&user, "8.8.8.8", "2026-01-05T10:00:00Z")).is_err());
        let mut exempt = p;
        exempt.exempt_roles = vec!["break-glass".into()];
        let bg = vec!["ADMIN".to_string(), "BREAK-GLASS".to_string()];
        assert!(evaluate(&[exempt], &ctx(&bg, "8.8.8.8", "2026-01-05T10:00:00Z")).is_ok());
        let mut off = policy("off");
        off.enabled = false;
        off.ip_deny = vec!["0.0.0.0/0".into()];
        assert!(evaluate(&[off], &ctx(&user, "8.8.8.8", "2026-01-05T10:00:00Z")).is_ok());
    }

    #[test]
    fn validation() {
        let mut p = policy("x");
        p.ip_allow = vec!["10.0.0.0/40".into()];
        assert!(validate_policies(&[p.clone()]).is_err());
        p.ip_allow = vec!["10.0.0.0/8".into()];
        p.allowed_start = "09:00".into();
        assert!(validate_policies(&[p.clone()]).is_err(), "half window");
        p.allowed_end = "25:00".into();
        assert!(validate_policies(&[p.clone()]).is_err());
        p.allowed_end = "18:00".into();
        p.allowed_days = vec![0];
        assert!(validate_policies(&[p.clone()]).is_err());
        p.allowed_days = vec![1, 7];
        assert!(validate_policies(&[p]).is_ok());
    }
}
