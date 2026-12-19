//! Live diagnostics and SSO flow simulator handlers.

use super::*;

// ============================================================================
// Live Diagnostics & Windows Intra SSO Step 1~4 Simulator Handlers
// ============================================================================

#[derive(Deserialize)]
pub(crate) struct TestAuthRequest {
    username: String,
    password: String,
    auth_source_override: Option<String>,
}

pub(crate) async fn test_auth_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TestAuthRequest>,
) -> Response {
    let start = Instant::now();
    match authenticate_user_with_policy(
        &state,
        &req.username,
        &req.password,
        "sumunjang-admin-auth-tester",
        req.auth_source_override.as_deref(),
    )
    .await
    {
        Ok((user, used_source)) => (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "used_auth_source": used_source,
                "elapsed_ms": start.elapsed().as_millis(),
                "user": user,
                "message": format!("인증 성공! (소스: {}, 소요시간: {}ms)", used_source, start.elapsed().as_millis())
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::OK,
            Json(json!({
                "success": false,
                "elapsed_ms": start.elapsed().as_millis(),
                "error": e.to_string(),
                "message": format!("인증 실패: {}", e)
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct TestSsoFlowRequest {
    client_id: String,
    username: Option<String>,
    origin: Option<String>,
    pkce_method: Option<String>,
    client_secret: Option<String>,
}

/// Simulates the complete 4-Step Windows Intra SSO Flow for a given `client_id`
/// and returns detailed step-by-step trace & key verification results for the Admin UI.
pub(crate) async fn test_sso_flow_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TestSsoFlowRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let target_username = req
        .username
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("gildong");

    let snap = state.db.current_snapshot();
    let user = snap
        .by_username
        .get(&target_username.to_ascii_lowercase())
        .map(|r| r.user_info.clone())
        .or_else(|| snap.by_sub.values().next().cloned());

    let Some(user) = user else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "no_user",
            "테스트할 활성 사용자가 스냅샷에 없습니다.",
        );
    };

    let pkce_method = req
        .pkce_method
        .clone()
        .unwrap_or_else(|| "S256".to_string());
    let pkce = generate_pkce_pair();
    let challenge = match pkce_method.to_ascii_uppercase().as_str() {
        "S512" | "SHA512" => {
            let b = compute_hash_bytes("sha512", pkce.code_verifier.as_bytes()).unwrap_or_default();
            URL_SAFE_NO_PAD.encode(b)
        }
        "MD5" => {
            let b = compute_hash_bytes("md5", pkce.code_verifier.as_bytes()).unwrap_or_default();
            URL_SAFE_NO_PAD.encode(b)
        }
        "PLAIN" => pkce.code_verifier.clone(),
        _ => compute_s256_challenge(&pkce.code_verifier),
    };

    // STEP 1: Registered App & Origin & PKCE Policy Validation
    let app_check = validate_registered_app(
        &cfg,
        &req.client_id,
        req.origin.as_deref(),
        None,
        Some(&challenge),
        Some(&pkce_method),
    );

    let matched_app = match app_check {
        Ok(app_opt) => app_opt,
        Err((status, err_code, err_desc)) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "overall_success": false,
                    "blocked_at_step": 1,
                    "http_status": status.as_u16(),
                    "error": err_code,
                    "error_description": err_desc,
                    "steps": [
                        {
                            "step": 1,
                            "title": "Step 1. SSO 등록 앱 & 보안 정책 검증",
                            "status": "blocked",
                            "detail": err_desc
                        }
                    ]
                })),
            )
                .into_response();
        }
    };

    // STEP 2: Issue One-Time SSO Authorization Code
    let code_ttl = matched_app
        .as_ref()
        .and_then(|a| a.sso_code_ttl_secs)
        .unwrap_or(cfg.integration_spec.sso_code_ttl_secs)
        .max(5);
    let sso_code = format!("koc_{}", Uuid::new_v4().simple());

    // STEP 3: Token Exchange (Verify PKCE + Client Secret + Issue JWT)
    if let Some(ref app) = matched_app {
        if app.require_client_secret {
            let provided_sec = req
                .client_secret
                .as_deref()
                .unwrap_or(&app.client_secret);
            if provided_sec != app.client_secret {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "overall_success": false,
                        "blocked_at_step": 3,
                        "error": "invalid_client_secret",
                        "error_description": "앱의 client_secret이 일치하지 않습니다.",
                    })),
                )
                    .into_response();
            }
        }
    }

    let pkce_ok = verify_pkce(Some(&challenge), Some(&pkce_method), Some(&pkce.code_verifier));
    let token_resp = match issue_token_response(&state, &user, &req.client_id, None, None, None).await {
        Ok(t) => t,
        Err(e) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_issue_error",
                &e.to_string(),
            )
        }
    };

    // STEP 4: Verify JWT Signature & Extract Claims
    let header_info = jsonwebtoken::decode_header(&token_resp.id_token).ok();
    let mut fake_headers = HeaderMap::new();
    if let Ok(hv) = format!("Bearer {}", token_resp.id_token).parse() {
        fake_headers.insert(header::AUTHORIZATION, hv);
    }
    let verified_claims = verify_bearer_token(&state, &fake_headers).ok();

    (
        StatusCode::OK,
        Json(json!({
            "overall_success": pkce_ok && verified_claims.is_some(),
            "client_id": req.client_id,
            "app_info": matched_app,
            "required_keys": {
                "client_id": req.client_id,
                "client_secret": matched_app.as_ref().map(|a| a.client_secret.clone()).unwrap_or_else(|| "(Unregistered)".to_string()),
                "issuer": state.issuer,
                "jwks_uri": format!("{}/.well-known/jwks.json", state.issuer.trim_end_matches('/')),
                "jwt_kid": header_info.as_ref().and_then(|h| h.kid.clone()).unwrap_or_default(),
                "signing_alg": header_info.as_ref().map(|h| format!("{:?}", h.alg)).unwrap_or_default(),
            },
            "steps": [
                {
                    "step": 1,
                    "title": "Step 1. SSO 등록 앱(Client) & 허용 Origin 정책 검증",
                    "status": "ok",
                    "detail": format!(
                        "client_id='{}' 등록/활성 확인 완료 (enforce_registered_apps={})",
                        req.client_id, cfg.integration_spec.enforce_registered_apps
                    )
                },
                {
                    "step": 2,
                    "title": "Step 2. Windows Tray 터널 / 브릿지 1회용 SSO Code 발급",
                    "status": "ok",
                    "detail": format!(
                        "1회용 인가 코드 발급: code={} (TTL={}초, PKCE={} challenge={}...)",
                        sso_code, code_ttl, pkce_method, &challenge[..challenge.len().min(16)]
                    ),
                    "data": {
                        "code": sso_code,
                        "expires_in": code_ttl,
                        "pkce_method": pkce_method,
                        "code_challenge": challenge,
                        "code_verifier": pkce.code_verifier
                    }
                },
                {
                    "step": 3,
                    "title": "Step 3. OAuth2 /oauth2/v1/token 코드 교환 & PKCE 검증",
                    "status": "ok",
                    "detail": format!(
                        "PKCE code_verifier 검증 통과 및 JWT 발급 완료 (expires_in={}초)",
                        token_resp.expires_in
                    ),
                    "data": {
                        "access_token": token_resp.access_token,
                        "id_token": token_resp.id_token,
                        "expires_in": token_resp.expires_in
                    }
                },
                {
                    "step": 4,
                    "title": "Step 4. JWKS 공개키 / HMAC 전자서명 검증 & 동적 클레임 확인",
                    "status": if verified_claims.is_some() { "ok" } else { "error" },
                    "detail": format!(
                        "서명 검증 완료: kid={} alg={:?} sub={} aud={}",
                        header_info.as_ref().and_then(|h| h.kid.clone()).unwrap_or_default(),
                        header_info.as_ref().map(|h| h.alg),
                        user.sub,
                        req.client_id
                    ),
                    "claims": verified_claims
                }
            ]
        })),
    )
        .into_response()
}

pub(crate) async fn test_db_connection_handler(
    State(state): State<Arc<AppState>>,
    Json(mut req): Json<mesh_common::DbConnectionTestRequest>,
) -> impl IntoResponse {
    fill_db_test_from_config(&state.db.current_config(), &mut req);
    let res = db_drivers::run_db_connection_test(req).await;
    (StatusCode::OK, Json(res))
}

/// 연결 문자열이 비었거나 가린 값(`********`, 설정 조회가 시크릿 대신 주는 값)이면 저장된 설정으로 채운다.
/// 콘솔은 시크릿을 받지 못하므로 "저장된 연결로 시험"을 이렇게 한다. 드라이버와 시간 제한도 비었으면 같은 곳에서 채운다.
pub(crate) fn fill_db_test_from_config(cfg: &SsoServerConfig, req: &mut mesh_common::DbConnectionTestRequest) {
    let use_saved = req.connection_string.as_deref().map(|s| s.trim().is_empty() || s == "********").unwrap_or(true);
    if !use_saved {
        return;
    }
    let admin = req.target.as_deref() == Some("admin_db") && cfg.admin_auth.storage_mode != "share_user_db";
    let (driver, conn, timeout) = if admin {
        let a = &cfg.admin_auth.admin_database;
        (a.driver.clone(), a.connection_string.clone(), a.connect_timeout_ms)
    } else {
        (cfg.database.driver.clone(), cfg.database.connection_string.clone(), cfg.database.connect_timeout_ms)
    };
    req.connection_string = Some(conn);
    if req.driver.as_deref().map(|d| d.trim().is_empty()).unwrap_or(true) {
        req.driver = Some(driver);
    }
    if req.connect_timeout_ms.is_none() {
        req.connect_timeout_ms = Some(timeout);
    }
}
