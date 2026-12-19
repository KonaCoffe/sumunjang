//! Risk-based access: scores a password login against the user's own recent history (new device, new
//! location, impossible travel) and decides allow / step-up (TOTP required) / deny. Extends conditional
//! access (`access_policy`) from static rules to behaviour. See `risk` in the config reference.

use super::*;
use crate::dynamic_db::LoginRecord;
use mesh_common::RiskConfig;
use std::net::IpAddr;

pub(crate) const DEVICE_COOKIE: &str = "sumunjang_did";

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RiskAction {
    Allow,
    StepUp,
    Deny,
}

#[derive(Debug, Clone)]
pub(crate) struct Assessment {
    pub score: u32,
    pub signals: Vec<&'static str>,
    pub action: RiskAction,
}

/// What we can tell about the current attempt.
#[derive(Debug, Clone)]
pub(crate) struct Observation {
    /// SHA-256 (prefix) of the device cookie, or of the User-Agent for clients without cookies
    pub device: String,
    pub ip: String,
    pub location: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub trusted_zone: bool,
}

/// Outcome of evaluating a login; `record` + `new_cookie` are applied only after the login fully succeeds.
pub(crate) struct RiskOutcome {
    pub obs: Observation,
    pub assessment: Assessment,
    /// `Some(value)` when this browser had no device cookie yet: set it on the final response
    pub new_cookie: Option<String>,
    pub active: bool,
}

fn short_hash(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().take(12).map(|b| format!("{:02x}", b)).collect()
}

fn valid_cookie_value(v: &str) -> bool {
    v.len() == 34 && v.starts_with("d_") && v[2..].chars().all(|c| c.is_ascii_hexdigit())
}

pub(crate) fn device_set_cookie(cfg: &SsoServerConfig, value: &str) -> String {
    let secure = if cfg.integration_spec.session_cookie_secure { "; Secure" } else { "" };
    // A year; HttpOnly so page scripts cannot read or clone it.
    format!("{}={}; Path=/; HttpOnly; SameSite=Lax{}; Max-Age=31536000", DEVICE_COOKIE, value, secure)
}

fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (r, p1, p2) = (6371.0_f64, a.0.to_radians(), b.0.to_radians());
    let (dp, dl) = ((b.0 - a.0).to_radians(), (b.1 - a.1).to_radians());
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * r * h.sqrt().asin()
}

/// Builds the observation from raw inputs (also used by the admin simulator).
pub(crate) fn observe_raw(
    risk: &RiskConfig,
    ip: &str,
    device_cookie: Option<&str>,
    user_agent: &str,
    hdr_country: Option<&str>,
    hdr_lat: Option<f64>,
    hdr_lon: Option<f64>,
) -> (Observation, Option<String>) {
    let (device, new_cookie) = match device_cookie.filter(|c| valid_cookie_value(c)) {
        Some(c) => (short_hash(c), None),
        None if device_cookie.is_some() || user_agent.is_empty() => {
            // browser flow without (or with a malformed) cookie: mint one
            let v = format!("d_{}", Uuid::new_v4().simple());
            (short_hash(&v), Some(v))
        }
        None => (format!("ua:{}", short_hash(user_agent)), None),
    };
    let parsed: Option<IpAddr> = ip.trim().parse().ok();
    let zone = parsed.and_then(|ip| risk.zones.iter().find(|z| z.cidrs.iter().any(|c| crate::access_policy::ip_matches(c, ip))));
    let (location, lat, lon, trusted_zone) = match zone {
        Some(z) => (Some(format!("zone:{}", z.name)), z.lat, z.lon, z.trusted),
        None => (
            hdr_country.map(|c| c.trim()).filter(|c| !c.is_empty() && c.len() <= 8).map(|c| format!("country:{}", c.to_ascii_uppercase())),
            hdr_lat.filter(|v| (-90.0..=90.0).contains(v)),
            hdr_lon.filter(|v| (-180.0..=180.0).contains(v)),
            false,
        ),
    };
    (Observation { device, ip: ip.to_string(), location, lat, lon, trusted_zone }, new_cookie)
}

/// Pure scoring: `history` is the user's recent successful logins, newest first.
pub(crate) fn score(risk: &RiskConfig, history: &[LoginRecord], obs: &Observation, now: i64) -> Assessment {
    let mut score = 0u32;
    let mut signals = Vec::new();
    // No history = baseline (first recorded login): nothing is anomalous yet.
    if !history.is_empty() {
        if !obs.trusted_zone && !history.iter().any(|h| h.device == obs.device) {
            score += risk.weight_new_device;
            signals.push("new_device");
        }
        if let Some(loc) = obs.location.as_deref() {
            if !obs.trusted_zone && !history.iter().any(|h| h.location.as_deref() == Some(loc)) {
                score += risk.weight_new_location;
                signals.push("new_location");
            }
        }
        if let (Some(lat), Some(lon)) = (obs.lat, obs.lon) {
            if let Some(prev) = history.iter().find(|h| h.lat.is_some() && h.lon.is_some()) {
                let km = haversine_km((prev.lat.unwrap_or(0.0), prev.lon.unwrap_or(0.0)), (lat, lon));
                // 1 minute floor avoids dividing by ~0 for back-to-back logins from far-apart points.
                let hours = ((now - prev.ts).max(60)) as f64 / 3600.0;
                if km >= 150.0 && km / hours > risk.max_travel_kmh as f64 {
                    score += risk.weight_impossible_travel;
                    signals.push("impossible_travel");
                }
            }
        }
    }
    let action = if risk.deny_score > 0 && score >= risk.deny_score {
        RiskAction::Deny
    } else if risk.step_up_score > 0 && score >= risk.step_up_score {
        RiskAction::StepUp
    } else {
        RiskAction::Allow
    };
    Assessment { score, signals, action }
}

fn header_f64(headers: &HeaderMap, name: &str) -> Option<f64> {
    if name.is_empty() {
        return None;
    }
    headers.get(name).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse().ok())
}

/// Evaluates a login attempt (password already verified). Cheap no-op when risk scoring is off.
pub(crate) fn evaluate(state: &AppState, user: &UserInfo, headers: &HeaderMap, ip: &str, client_id: &str) -> RiskOutcome {
    let cfg = state.db.current_config();
    let risk = &cfg.risk;
    let inactive = |obs: Observation| RiskOutcome {
        obs,
        assessment: Assessment { score: 0, signals: vec![], action: RiskAction::Allow },
        new_cookie: None,
        active: false,
    };
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let cookie = crate::authorize::extract_cookie_value(headers, DEVICE_COOKIE);
    // Geo headers are only believable when a trusted proxy sits in front (same trust boundary as X-Forwarded-For).
    let trust = cfg.login_protection.trust_forwarded_for;
    let hdr = |name: &str| if trust && !name.is_empty() { headers.get(name).and_then(|v| v.to_str().ok()) } else { None };
    // A browser flow is recognised by its cookie jar; plain API clients (no cookie header at all) fall back to UA.
    let browser_flow = headers.get(header::COOKIE).is_some() || headers.get(header::ORIGIN).is_some() || headers.get(header::REFERER).is_some();
    let (obs, new_cookie) = observe_raw(
        risk,
        ip,
        if browser_flow { Some(cookie.as_deref().unwrap_or("")) } else { cookie.as_deref() },
        if browser_flow { "" } else { ua },
        hdr(&risk.country_header),
        if trust { header_f64(headers, &risk.lat_header) } else { None },
        if trust { header_f64(headers, &risk.lon_header) } else { None },
    );
    if !risk.enabled || user.roles.iter().any(|r| risk.exempt_roles.iter().any(|e| e.eq_ignore_ascii_case(r))) {
        return inactive(obs);
    }
    let now = Utc::now().timestamp();
    let history = state.db.login_history(&user.username, now - risk.history_days as i64 * 86_400);
    let assessment = score(risk, &history, &obs, now);
    if assessment.score > 0 {
        state.db.log_audit(
            "RISK_ASSESSED",
            &user.username,
            client_id,
            &format!(
                "score={} action={:?} signals={} ip={} location={}",
                assessment.score,
                assessment.action,
                assessment.signals.join(","),
                obs.ip,
                obs.location.as_deref().unwrap_or("-")
            ),
        );
    }
    RiskOutcome { obs, assessment, new_cookie, active: true }
}

/// Learns from a fully successful login (called after MFA/step-up passed).
pub(crate) fn record_success(state: &AppState, user: &UserInfo, outcome: &RiskOutcome) {
    if !outcome.active {
        return;
    }
    let now = Utc::now().timestamp();
    let keep = now - state.db.current_config().risk.history_days as i64 * 86_400;
    state.db.record_login(
        &user.username,
        &LoginRecord {
            device: outcome.obs.device.clone(),
            ip: outcome.obs.ip.clone(),
            location: outcome.obs.location.clone(),
            lat: outcome.obs.lat,
            lon: outcome.obs.lon,
            ts: now,
        },
        keep,
    );
}

pub(crate) fn deny_response(state: &AppState, user: &UserInfo, outcome: &RiskOutcome, client_id: &str) -> Response {
    state.db.log_audit(
        "RISK_DENIED",
        &user.username,
        client_id,
        &format!("score={} signals={}", outcome.assessment.score, outcome.assessment.signals.join(",")),
    );
    oauth_error(StatusCode::FORBIDDEN, "access_denied", "평소와 다른 환경에서의 로그인으로 판단되어 차단되었습니다. 관리자에게 문의하세요.")
}

/// Config-save validation.
pub(crate) fn validate(risk: &RiskConfig) -> Result<(), String> {
    if !matches!(risk.step_up_unenrolled.as_str(), "allow" | "deny") {
        return Err("risk.step_up_unenrolled는 allow 또는 deny여야 합니다.".to_string());
    }
    if risk.deny_score > 0 && risk.step_up_score > 0 && risk.deny_score < risk.step_up_score {
        return Err("risk.deny_score는 step_up_score 이상이어야 합니다.".to_string());
    }
    if risk.history_days == 0 || risk.history_days > 3650 {
        return Err("risk.history_days는 1~3650이어야 합니다.".to_string());
    }
    for z in &risk.zones {
        if z.name.trim().is_empty() {
            return Err("risk.zones: name이 비어 있습니다.".to_string());
        }
        for rule in &z.cidrs {
            let ok = match rule.trim().split_once('/') {
                Some((n, b)) => n.parse::<IpAddr>().ok().zip(b.parse::<u32>().ok()).map(|(n, b)| b <= if n.is_ipv4() { 32 } else { 128 }).unwrap_or(false),
                None => rule.trim().parse::<IpAddr>().is_ok(),
            };
            if !ok {
                return Err(format!("risk.zones['{}']: 잘못된 IP/CIDR '{}'", z.name, rule));
            }
        }
        if z.lat.is_some() != z.lon.is_some() || z.lat.map(|v| !(-90.0..=90.0).contains(&v)).unwrap_or(false) || z.lon.map(|v| !(-180.0..=180.0).contains(&v)).unwrap_or(false) {
            return Err(format!("risk.zones['{}']: lat(-90~90)/lon(-180~180)는 함께 올바르게 지정해야 합니다.", z.name));
        }
    }
    Ok(())
}

// ---- admin endpoints ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct SimRequest {
    username: String,
    ip: String,
    /// `sumunjang_did` cookie value of the "device" (omit/empty = a device never seen before)
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    lat: Option<f64>,
    #[serde(default)]
    lon: Option<f64>,
}

/// `POST /api/admin/test/risk` — what score/action this login would get right now (nothing is recorded).
pub(crate) async fn test_risk_handler(State(state): State<Arc<AppState>>, Json(req): Json<SimRequest>) -> Response {
    let cfg = state.db.current_config();
    let (obs, _) = observe_raw(&cfg.risk, &req.ip, Some(req.device_id.as_deref().unwrap_or("")), "", req.country.as_deref(), req.lat, req.lon);
    let now = Utc::now().timestamp();
    let history = state.db.login_history(&req.username, now - cfg.risk.history_days as i64 * 86_400);
    let a = score(&cfg.risk, &history, &obs, now);
    (
        StatusCode::OK,
        Json(json!({
            "enabled": cfg.risk.enabled,
            "score": a.score,
            "signals": a.signals,
            "action": format!("{:?}", a.action).to_ascii_lowercase(),
            "location": obs.location,
            "trusted_zone": obs.trusted_zone,
            "history_entries": history.len(),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    username: String,
}

/// `GET /api/admin/risk/history?username=` — recent successful logins the scorer compares against.
pub(crate) async fn risk_history_handler(State(state): State<Arc<AppState>>, Query(q): Query<HistoryQuery>) -> Response {
    let days = state.db.current_config().risk.history_days as i64;
    let h = state.db.login_history(&q.username, Utc::now().timestamp() - days * 86_400);
    (StatusCode::OK, Json(json!({ "items": h }))).into_response()
}

/// `POST /api/admin/risk/reset {"username"}` (SUPER_ADMIN) — forget the user's devices/locations (e.g. after
/// a confirmed compromise or a new laptop rollout); the next login is the new baseline.
pub(crate) async fn risk_reset_handler(State(state): State<Arc<AppState>>, Json(req): Json<HistoryQuery>) -> Response {
    let n = state.db.clear_login_history(&req.username);
    state.db.log_audit("RISK_HISTORY_RESET", "ADMIN", &req.username, &format!("rows={}", n));
    (StatusCode::OK, Json(json!({ "status": "ok", "removed": n }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> RiskConfig {
        RiskConfig { enabled: true, ..RiskConfig::default() }
    }

    fn rec(device: &str, loc: Option<&str>, ll: Option<(f64, f64)>, ts: i64) -> LoginRecord {
        LoginRecord { device: device.into(), ip: "1.1.1.1".into(), location: loc.map(str::to_string), lat: ll.map(|p| p.0), lon: ll.map(|p| p.1), ts }
    }

    fn obs(device: &str, loc: Option<&str>, ll: Option<(f64, f64)>) -> Observation {
        Observation { device: device.into(), ip: "2.2.2.2".into(), location: loc.map(str::to_string), lat: ll.map(|p| p.0), lon: ll.map(|p| p.1), trusted_zone: false }
    }

    const SEOUL: (f64, f64) = (37.5665, 126.9780);
    const BUSAN: (f64, f64) = (35.1796, 129.0756);
    const NYC: (f64, f64) = (40.7128, -74.0060);

    #[test]
    fn first_login_is_baseline_and_known_device_location_score_zero() {
        let c = cfg();
        assert_eq!(score(&c, &[], &obs("d1", Some("country:KR"), None), 1000).score, 0);
        let h = [rec("d1", Some("country:KR"), None, 900)];
        let a = score(&c, &h, &obs("d1", Some("country:KR"), None), 1000);
        assert_eq!((a.score, a.action), (0, RiskAction::Allow));
    }

    #[test]
    fn new_device_and_new_location_accumulate_into_step_up() {
        let c = cfg();
        let h = [rec("d1", Some("country:KR"), None, 900)];
        let dev = score(&c, &h, &obs("d2", Some("country:KR"), None), 1000);
        assert_eq!((dev.score, dev.signals.clone(), dev.action), (30, vec!["new_device"], RiskAction::Allow));
        let both = score(&c, &h, &obs("d2", Some("country:US"), None), 1000);
        assert_eq!((both.score, both.action), (60, RiskAction::StepUp));
        assert_eq!(both.signals, vec!["new_device", "new_location"]);
    }

    #[test]
    fn impossible_travel_only_when_too_fast_and_far() {
        let c = cfg();
        let h = [rec("d1", Some("zone:seoul"), Some(SEOUL), 1000)];
        // Seoul -> New York (~11,000 km) 1 hour later: impossible
        let a = score(&c, &h, &obs("d1", Some("zone:seoul"), Some(NYC)), 1000 + 3600);
        assert!(a.signals.contains(&"impossible_travel"));
        // same trip after 20 hours is fine (~550 km/h)
        let b = score(&c, &h, &obs("d1", Some("zone:seoul"), Some(NYC)), 1000 + 20 * 3600);
        assert!(!b.signals.contains(&"impossible_travel"));
        // Seoul -> Busan (~325 km) 10 minutes later is ~1950 km/h: flagged; but 4 hours later it is not
        assert!(score(&c, &h, &obs("d1", None, Some(BUSAN)), 1000 + 600).signals.contains(&"impossible_travel"));
        assert!(score(&c, &h, &obs("d1", None, Some(BUSAN)), 1000 + 4 * 3600).signals.is_empty());
        // short hops never count (noise)
        assert!(score(&c, &h, &obs("d1", None, Some((37.6, 127.0))), 1060).signals.is_empty());
    }

    #[test]
    fn thresholds_pick_deny_over_step_up_and_zero_disables() {
        let mut c = cfg();
        c.deny_score = 90;
        let h = [rec("d1", Some("country:KR"), Some(SEOUL), 1000)];
        let a = score(&c, &h, &obs("d2", Some("country:US"), Some(NYC)), 1000 + 3600);
        assert_eq!((a.score, a.action), (120, RiskAction::Deny));
        c.deny_score = 0;
        c.step_up_score = 0;
        assert_eq!(score(&c, &h, &obs("d2", Some("country:US"), Some(NYC)), 1000 + 3600).action, RiskAction::Allow);
    }

    #[test]
    fn trusted_zone_skips_device_and_location_points() {
        let c = cfg();
        let h = [rec("d1", Some("country:KR"), None, 900)];
        let mut o = obs("d9", Some("zone:office"), None);
        o.trusted_zone = true;
        assert_eq!(score(&c, &h, &o, 1000).score, 0);
    }

    #[test]
    fn observe_resolves_zones_cookies_and_headers() {
        let mut c = cfg();
        c.zones = vec![mesh_common::RiskZone { name: "hq".into(), cidrs: vec!["10.0.0.0/8".into()], lat: Some(37.5), lon: Some(127.0), trusted: true }];
        let (o, cookie) = observe_raw(&c, "10.1.2.3", Some(""), "", None, None, None);
        assert_eq!((o.location.as_deref(), o.trusted_zone), (Some("zone:hq"), true));
        assert!(cookie.as_deref().map(valid_cookie_value).unwrap_or(false), "a browser without a cookie gets one minted");
        let (o2, none) = observe_raw(&c, "8.8.8.8", Some(&cookie.unwrap()), "", Some(" kr "), Some(95.0), Some(10.0));
        assert_eq!(o2.location.as_deref(), Some("country:KR"));
        assert!(none.is_none() && o2.lat.is_none(), "out-of-range latitude is ignored");
        let (o3, _) = observe_raw(&c, "8.8.8.8", None, "curl/8", None, None, None);
        assert!(o3.device.starts_with("ua:"));
        let (o4, minted) = observe_raw(&c, "8.8.8.8", Some("evil-forged-value"), "", None, None, None);
        assert!(minted.is_some() && !o4.device.contains("evil"), "malformed cookie is replaced, never trusted");
    }

    #[test]
    fn validation_catches_bad_config() {
        let mut c = cfg();
        assert!(validate(&c).is_ok());
        c.deny_score = 10;
        assert!(validate(&c).is_err(), "deny below step-up");
        c.deny_score = 0;
        c.zones = vec![mesh_common::RiskZone { name: "x".into(), cidrs: vec!["300.1.1.1/8".into()], lat: None, lon: None, trusted: false }];
        assert!(validate(&c).is_err());
        c.zones[0].cidrs = vec!["10.0.0.0/8".into()];
        c.zones[0].lat = Some(1.0);
        assert!(validate(&c).is_err(), "lat without lon");
    }
}
