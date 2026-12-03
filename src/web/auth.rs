use super::*;
use std::collections::HashSet;

const ALLOWED_API_KEY_SCOPES: &[&str] = &[
    "operator.read",
    "operator.write",
    "operator.admin",
    "operator.approvals",
];

pub(super) async fn api_auth_status(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let hash = call_blocking(state.app_state.db.clone(), |db| db.get_auth_password_hash())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let has_password = hash.is_some();
    let using_default_password = hash
        .as_deref()
        .map(|h| verify_password_hash(h, DEFAULT_WEB_PASSWORD))
        .unwrap_or(false);
    let authenticated = require_scope(&state, &headers, AuthScope::Read)
        .await
        .is_ok();
    Ok(Json(json!({
        "ok": true,
        "authenticated": authenticated,
        "has_password": has_password,
        "using_default_password": using_default_password
    })))
}

pub(super) async fn api_auth_set_password(
    headers: HeaderMap,
    State(state): State<WebState>,
    Json(body): Json<SetPasswordRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let has_password = call_blocking(state.app_state.db.clone(), |db| db.get_auth_password_hash())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .is_some();
    let bootstrap_mode = !has_password;
    let actor = if bootstrap_mode {
        let provided = bootstrap_token_from_headers(&headers).ok_or((
            StatusCode::UNAUTHORIZED,
            "missing bootstrap token".to_string(),
        ))?;
        let expected = {
            let guard = state.bootstrap_token.lock().await;
            guard.clone()
        };
        if expected.as_deref() != Some(provided.as_str()) {
            return Err((StatusCode::UNAUTHORIZED, "invalid bootstrap token".into()));
        }
        "bootstrap-token".to_string()
    } else {
        require_scope(&state, &headers, AuthScope::Admin)
            .await?
            .actor
    };
    let password = body.password.trim();
    if password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "password must be at least 8 chars".into(),
        ));
    }
    let hash = make_password_hash(password);
    call_blocking(state.app_state.db.clone(), move |db| {
        db.upsert_auth_password_hash(&hash)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if bootstrap_mode {
        let mut guard = state.bootstrap_token.lock().await;
        *guard = None;
    }
    audit_log(
        &state,
        "operator",
        &actor,
        "auth.set_password",
        None,
        "ok",
        None,
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

/// Headers a reverse proxy adds. A request carrying any of them did not
/// originate on this machine, even when the TCP peer is loopback (the proxy).
pub(crate) const FORWARDING_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "x-forwarded-host",
    "x-original-forwarded-for",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "x-cluster-client-ip",
    "via",
];

/// Whether a `Host` / `Origin` authority names this machine by a loopback
/// name or address (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`),
/// with or without a port.
fn authority_is_loopback(authority: &str) -> bool {
    let authority = authority.trim();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, _)) => v6,
            None => return false,
        }
    } else {
        authority
            .rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// A browser request whose `Host` or `Origin` is not a loopback name came
/// from a page that is not this console: DNS rebinding (`evil.example`
/// resolving to 127.0.0.1, so `Host: evil.example`) or a cross-site form
/// post (`Origin: https://evil.example`). Absent headers are not evidence.
fn browser_context_is_loopback(headers: &HeaderMap) -> bool {
    let host_ok = headers
        .get(axum::http::header::HOST)
        .map(|v| v.to_str().is_ok_and(authority_is_loopback))
        .unwrap_or(true);
    let origin_ok = headers
        .get(axum::http::header::ORIGIN)
        .map(|v| {
            v.to_str().is_ok_and(|origin| {
                origin
                    .split_once("://")
                    .is_some_and(|(_, rest)| authority_is_loopback(rest.trim_end_matches('/')))
            })
        })
        .unwrap_or(true);
    host_ok && origin_ok
}

/// Error code returned when the default password is used from elsewhere.
pub(crate) const DEFAULT_PASSWORD_REMOTE_ERROR: &str = "default_password_local_only";

/// Whether a request provably comes from this machine: the TCP peer is a
/// loopback address, no proxy forwarded it, and a browser sent it from a
/// loopback page (not a rebound or foreign origin). An unknown peer is not
/// local.
pub(crate) fn request_is_local(peer: Option<std::net::SocketAddr>, headers: &HeaderMap) -> bool {
    let Some(peer) = peer else {
        return false;
    };
    let ip = match peer.ip() {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    ip.is_loopback()
        && !FORWARDING_HEADERS.iter().any(|h| headers.contains_key(*h))
        && browser_context_is_loopback(headers)
}

/// Whether `web_host` binds only loopback interfaces.
pub(crate) fn bind_host_is_loopback(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn default_password_refusal() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "ok": false,
            "error": DEFAULT_PASSWORD_REMOTE_ERROR,
            "message": "This server still uses the default password, which only works from the \
                        machine it runs on. Set your own operator password, then sign in again.",
            "how_to_fix": [
                "microclaw web password <new-password>   (on the server; min 8 chars)",
                "microclaw setup   (Storage section: Web console password)",
                format!("{WEB_PASSWORD_ENV}=<new-password>   (environment variable, read at startup; for containers)"),
            ],
            "docs": "https://microclaw.org/docs/upgrade-1.0#default-password",
        })),
    )
        .into_response()
}

/// What `apply_startup_password` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupPassword {
    /// A custom password was already stored; nothing changed.
    Custom,
    /// `MICROCLAW_WEB_PASSWORD` was stored as the operator password.
    FromEnv,
    /// No custom password: the default one is in effect (loopback only).
    Default,
}

/// Decide the operator password at startup. The environment value is applied
/// only while no custom password is stored (none at all, or still the
/// default), so it never overrides a password set by the operator later.
pub(crate) fn apply_startup_password(
    db: &microclaw::engine::storage::db::Database,
    env_password: Option<&str>,
) -> Result<StartupPassword, microclaw::protocol::error::MicroClawError> {
    let stored = db.get_auth_password_hash()?;
    let custom = stored
        .as_deref()
        .map(|h| !verify_password_hash(h, DEFAULT_WEB_PASSWORD))
        .unwrap_or(false);
    if custom {
        if env_password.is_some() {
            info!("{WEB_PASSWORD_ENV} is set but an operator password is already stored; keeping the stored one");
        }
        return Ok(StartupPassword::Custom);
    }
    if let Some(candidate) = env_password.map(str::trim).filter(|v| !v.is_empty()) {
        if candidate.len() < 8 {
            warn!("{WEB_PASSWORD_ENV} ignored: the password must be at least 8 characters");
        } else if candidate == DEFAULT_WEB_PASSWORD {
            warn!("{WEB_PASSWORD_ENV} ignored: it is the default password");
        } else {
            db.upsert_auth_password_hash(&make_password_hash(candidate))?;
            return Ok(StartupPassword::FromEnv);
        }
    }
    if stored.is_none() {
        db.upsert_auth_password_hash(&make_password_hash(DEFAULT_WEB_PASSWORD))?;
    }
    Ok(StartupPassword::Default)
}

pub(super) async fn api_auth_login(
    connect: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
    State(state): State<WebState>,
    Json(body): Json<LoginRequest>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let client_key = client_key_from_headers_with_config(&headers, &state.app_state.config);
    let allowed = state
        .auth_hub
        .allow_login_attempt(&client_key, 5, Duration::from_secs(60))
        .await;
    if !allowed {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many login attempts".into(),
        ));
    }

    let maybe_hash = call_blocking(state.app_state.db.clone(), |db| db.get_auth_password_hash())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(hash) = maybe_hash else {
        return Err((StatusCode::BAD_REQUEST, "password is not configured".into()));
    };
    // The default password is a first-run convenience for the machine the
    // server runs on. From anywhere else (or through a proxy) every attempt is
    // refused until the operator sets a password of their own.
    if verify_password_hash(&hash, DEFAULT_WEB_PASSWORD)
        && !request_is_local(connect.map(|c| c.0), &headers)
    {
        audit_log(
            &state,
            "operator",
            "login",
            "auth.login",
            None,
            "denied",
            Some(DEFAULT_PASSWORD_REMOTE_ERROR),
        )
        .await;
        return Ok(default_password_refusal());
    }
    if !verify_password_hash(&hash, &body.password) {
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()));
    }
    if hash.starts_with("v1$") {
        let upgraded = make_password_hash(&body.password);
        if !upgraded.is_empty() {
            let _ = call_blocking(state.app_state.db.clone(), move |db| {
                db.upsert_auth_password_hash(&upgraded)
            })
            .await;
        }
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let remember_days = body.remember_days.unwrap_or(30).clamp(1, 90);
    let expires_at = (chrono::Utc::now() + chrono::Duration::days(remember_days)).to_rfc3339();
    let expires_http = chrono::DateTime::parse_from_rfc3339(&expires_at)
        .map(|dt| {
            dt.with_timezone(&chrono::Utc)
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
        })
        .unwrap_or_else(|_| "Tue, 19 Jan 2038 03:14:07 GMT".to_string());

    let label = body.label.clone();
    let expires_clone = expires_at.clone();
    let session_clone = session_id.clone();
    call_blocking(state.app_state.db.clone(), move |db| {
        db.create_auth_session(&session_clone, label.as_deref(), &expires_clone)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Browsers do not send Secure cookies on plain HTTP localhost.
    let secure_cookie = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("https://"))
            .unwrap_or(false)
        || headers
            .get("referer")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("https://"))
            .unwrap_or(false);

    let csrf_token = uuid::Uuid::new_v4().to_string();
    let cookie = session_cookie_header(&session_id, &expires_http, secure_cookie);
    let csrf_cookie = csrf_cookie_header(&csrf_token, &expires_http, secure_cookie);
    audit_log(&state, "operator", "login", "auth.login", None, "ok", None).await;
    Ok((
        StatusCode::OK,
        axum::response::AppendHeaders([("set-cookie", cookie), ("set-cookie", csrf_cookie)]),
        Json(json!({
            "ok": true,
            "expires_at": expires_at,
            "csrf_token": csrf_token,
            "session_id": session_id
        })),
    )
        .into_response())
}

pub(super) async fn api_auth_logout(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    if let Some(session_id) = parse_cookie(&headers, "mc_session") {
        let _ = call_blocking(state.app_state.db.clone(), move |db| {
            db.revoke_auth_session(&session_id)
        })
        .await;
    }
    Ok((
        StatusCode::OK,
        axum::response::AppendHeaders([
            ("set-cookie", clear_session_cookie_header()),
            ("set-cookie", clear_csrf_cookie_header()),
        ]),
        Json(json!({"ok": true})),
    ))
}

pub(super) async fn api_auth_api_keys(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Admin).await?;
    let keys = call_blocking(state.app_state.db.clone(), |db| db.list_api_keys())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let keys_json = keys
        .into_iter()
        .map(|k| {
            json!({
                "id": k.id,
                "label": k.label,
                "prefix": k.prefix,
                "created_at": k.created_at,
                "revoked_at": k.revoked_at,
                "expires_at": k.expires_at,
                "last_used_at": k.last_used_at,
                "rotated_from_key_id": k.rotated_from_key_id,
                "scopes": k.scopes
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({"ok": true, "keys": keys_json})))
}

pub(super) async fn api_auth_create_api_key(
    headers: HeaderMap,
    State(state): State<WebState>,
    Json(body): Json<CreateApiKeyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let identity = require_scope(&state, &headers, AuthScope::Admin).await?;
    let label = body.label.trim().to_string();
    if label.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "label is required".into()));
    }
    if body.scopes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "at least one scope is required".into(),
        ));
    }
    let raw_key = format!("mk_{}", uuid::Uuid::new_v4().simple());
    let prefix = raw_key.chars().take(10).collect::<String>();
    let hash = sha256_hex(&raw_key);
    let scopes = normalize_api_key_scopes(body.scopes)
        .map_err(|msg| (StatusCode::BAD_REQUEST, msg.to_string()))?;
    let expires_at = body
        .expires_days
        .map(|d| d.clamp(1, 3650))
        .map(|d| (chrono::Utc::now() + chrono::Duration::days(d)).to_rfc3339());
    let prefix_for_save = prefix.clone();
    let scopes_for_save = scopes.clone();
    let expires_for_save = expires_at.clone();
    call_blocking(state.app_state.db.clone(), move |db| {
        db.create_api_key(
            &label,
            &hash,
            &prefix_for_save,
            &scopes_for_save,
            expires_for_save.as_deref(),
            None,
        )
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "auth.api_key.create",
        Some(&prefix),
        "ok",
        None,
    )
    .await;
    Ok(Json(
        json!({"ok": true, "api_key": raw_key, "prefix": prefix, "scopes": scopes, "expires_at": expires_at}),
    ))
}

pub(super) async fn api_auth_revoke_api_key(
    headers: HeaderMap,
    State(state): State<WebState>,
    Path(key_id): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let identity = require_scope(&state, &headers, AuthScope::Admin).await?;
    let revoked = call_blocking(state.app_state.db.clone(), move |db| {
        db.revoke_api_key(key_id)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "auth.api_key.revoke",
        Some(&key_id.to_string()),
        if revoked { "ok" } else { "miss" },
        None,
    )
    .await;
    Ok(Json(json!({"ok": true, "revoked": revoked})))
}

pub(super) async fn api_auth_rotate_api_key(
    headers: HeaderMap,
    State(state): State<WebState>,
    Path(key_id): Path<i64>,
    Json(body): Json<RotateApiKeyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let identity = require_scope(&state, &headers, AuthScope::Admin).await?;
    let keys = call_blocking(state.app_state.db.clone(), |db| db.list_api_keys())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(old) = keys.into_iter().find(|k| k.id == key_id) else {
        return Err((StatusCode::NOT_FOUND, "api key not found".into()));
    };
    let scopes = match body.scopes {
        Some(candidate) => normalize_api_key_scopes(candidate)
            .map_err(|msg| (StatusCode::BAD_REQUEST, msg.to_string()))?,
        None => old.scopes,
    };
    let label = body
        .label
        .unwrap_or_else(|| format!("{} (rotated)", old.label));
    let raw_key = format!("mk_{}", uuid::Uuid::new_v4().simple());
    let prefix = raw_key.chars().take(10).collect::<String>();
    let hash = sha256_hex(&raw_key);
    let expires_at = body
        .expires_days
        .map(|d| d.clamp(1, 3650))
        .map(|d| (chrono::Utc::now() + chrono::Duration::days(d)).to_rfc3339());
    let scopes_for_save = scopes.clone();
    let expires_for_save = expires_at.clone();
    let prefix_for_save = prefix.clone();
    call_blocking(state.app_state.db.clone(), move |db| {
        let new_id = db.create_api_key(
            &label,
            &hash,
            &prefix_for_save,
            &scopes_for_save,
            expires_for_save.as_deref(),
            Some(key_id),
        )?;
        let _ = db.rotate_api_key_revoke_old(key_id)?;
        Ok(new_id)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "auth.api_key.rotate",
        Some(&key_id.to_string()),
        "ok",
        Some(&prefix),
    )
    .await;
    Ok(Json(json!({
        "ok": true,
        "api_key": raw_key,
        "prefix": prefix,
        "scopes": scopes,
        "expires_at": expires_at
    })))
}

fn normalize_api_key_scopes(scopes: Vec<String>) -> Result<Vec<String>, &'static str> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for scope in scopes.into_iter().map(|s| s.trim().to_string()) {
        if scope.is_empty() {
            continue;
        }
        if !ALLOWED_API_KEY_SCOPES.contains(&scope.as_str()) {
            return Err("invalid scope");
        }
        if seen.insert(scope.clone()) {
            normalized.push(scope);
        }
    }
    if normalized.is_empty() {
        return Err("at least one scope is required");
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::normalize_api_key_scopes;

    #[test]
    fn normalize_api_key_scopes_trims_and_dedupes() {
        let scopes = vec![
            " operator.read ".to_string(),
            "operator.read".to_string(),
            "operator.write".to_string(),
            "".to_string(),
        ];
        let out = normalize_api_key_scopes(scopes).expect("normalized scopes");
        assert_eq!(out, vec!["operator.read", "operator.write"]);
    }

    #[test]
    fn normalize_api_key_scopes_rejects_invalid_scope() {
        let scopes = vec!["operator.root".to_string()];
        let err = normalize_api_key_scopes(scopes).expect_err("expected invalid scope");
        assert_eq!(err, "invalid scope");
    }

    #[test]
    fn normalize_api_key_scopes_requires_non_empty() {
        let scopes = vec![" ".to_string()];
        let err = normalize_api_key_scopes(scopes).expect_err("expected non-empty scope error");
        assert_eq!(err, "at least one scope is required");
    }
}

#[cfg(test)]
mod default_password_tests {
    use super::*;
    use crate::web::test_prelude::*;
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    fn login_request(
        peer: Option<&str>,
        extra_header: Option<(&str, &str)>,
        password: &str,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json");
        if let Some((name, value)) = extra_header {
            builder = builder.header(name, value);
        }
        let mut req = builder
            .body(Body::from(json!({ "password": password }).to_string()))
            .unwrap();
        if let Some(peer) = peer {
            req.extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        }
        req
    }

    async fn state_with_password(env: Option<&'static str>) -> (WebState, StartupPassword) {
        let web_state = test_web_state(Box::new(DummyLlm), WebLimits::default());
        let outcome = call_blocking(web_state.app_state.db.clone(), move |db| {
            apply_startup_password(db, env)
        })
        .await
        .unwrap();
        (web_state, outcome)
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn default_password_logs_in_from_loopback() {
        let (web_state, outcome) = state_with_password(None).await;
        assert_eq!(outcome, StartupPassword::Default);
        for peer in ["127.0.0.1:50000", "[::1]:50000", "[::ffff:127.0.0.1]:50000"] {
            let resp = build_router(web_state.clone())
                .oneshot(login_request(Some(peer), None, DEFAULT_WEB_PASSWORD))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{peer}");
        }
    }

    #[tokio::test]
    async fn default_password_accepts_loopback_host_and_origin() {
        for header in [
            ("host", "127.0.0.1:3900"),
            ("host", "localhost:3900"),
            ("host", "[::1]:3900"),
            ("host", "app.localhost"),
            ("origin", "http://127.0.0.1:3900"),
            ("origin", "http://localhost:3900"),
        ] {
            // A fresh state per case: the login rate limit allows 5 a minute.
            let (web_state, _) = state_with_password(None).await;
            let resp = build_router(web_state.clone())
                .oneshot(login_request(
                    Some("127.0.0.1:50000"),
                    Some(header),
                    DEFAULT_WEB_PASSWORD,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{header:?}");
        }
    }

    #[tokio::test]
    async fn default_password_is_refused_from_other_machines() {
        let (web_state, _) = state_with_password(None).await;
        for peer in [Some("192.168.1.20:50000"), Some("203.0.113.9:443"), None] {
            let resp = build_router(web_state.clone())
                .oneshot(login_request(peer, None, DEFAULT_WEB_PASSWORD))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{peer:?}");
            let value = body_json(resp).await;
            assert_eq!(value["error"], DEFAULT_PASSWORD_REMOTE_ERROR);
            let fixes = value["how_to_fix"].as_array().unwrap();
            assert_eq!(fixes.len(), 3);
            assert!(fixes[0]
                .as_str()
                .unwrap()
                .contains("microclaw web password"));
            assert!(fixes[1].as_str().unwrap().contains("microclaw setup"));
            assert!(fixes[2]
                .as_str()
                .unwrap()
                .contains("MICROCLAW_WEB_PASSWORD"));
        }
    }

    #[tokio::test]
    async fn default_password_is_refused_behind_a_proxy_on_loopback() {
        for header in [
            ("x-forwarded-for", "203.0.113.9"),
            ("forwarded", "for=203.0.113.9;proto=https"),
            ("x-real-ip", "203.0.113.9"),
            ("x-forwarded-host", "bot.example.com"),
            ("cf-connecting-ip", "203.0.113.9"),
            ("true-client-ip", "203.0.113.9"),
            ("via", "1.1 caddy"),
            // DNS rebinding: a foreign name that resolved to 127.0.0.1.
            ("host", "rebind.attacker.example:3900"),
            // A cross-site form post from another page.
            ("origin", "https://evil.example"),
            ("origin", "null"),
        ] {
            // A fresh state per case: the login rate limit allows 5 a minute.
            let (web_state, _) = state_with_password(None).await;
            let resp = build_router(web_state.clone())
                .oneshot(login_request(
                    Some("127.0.0.1:50000"),
                    Some(header),
                    DEFAULT_WEB_PASSWORD,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{}", header.0);
            assert_eq!(
                body_json(resp).await["error"],
                DEFAULT_PASSWORD_REMOTE_ERROR
            );
        }
    }

    #[tokio::test]
    async fn custom_password_works_from_any_address() {
        let (web_state, _) = state_with_password(None).await;
        let hash = make_password_hash("my-own-passw0rd");
        call_blocking(web_state.app_state.db.clone(), move |db| {
            db.upsert_auth_password_hash(&hash)
        })
        .await
        .unwrap();
        for (peer, header) in [
            (Some("203.0.113.9:443"), None),
            (
                Some("127.0.0.1:50000"),
                Some(("x-forwarded-for", "203.0.113.9")),
            ),
            (None, None),
        ] {
            let resp = build_router(web_state.clone())
                .oneshot(login_request(peer, header, "my-own-passw0rd"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{peer:?} {header:?}");
        }
        // The default password is simply wrong now, from anywhere.
        let resp = build_router(web_state.clone())
            .oneshot(login_request(
                Some("127.0.0.1:50000"),
                None,
                DEFAULT_WEB_PASSWORD,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn env_password_is_applied_only_without_a_custom_password() {
        let (web_state, outcome) = state_with_password(Some("from-env-passw0rd")).await;
        assert_eq!(outcome, StartupPassword::FromEnv);
        let resp = build_router(web_state.clone())
            .oneshot(login_request(
                Some("203.0.113.9:443"),
                None,
                "from-env-passw0rd",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // A later start with a different env value keeps the stored password.
        let db = web_state.app_state.db.clone();
        let second = call_blocking(db, |db| {
            apply_startup_password(db, Some("another-passw0rd"))
        })
        .await
        .unwrap();
        assert_eq!(second, StartupPassword::Custom);
        let resp = build_router(web_state.clone())
            .oneshot(login_request(
                Some("203.0.113.9:443"),
                None,
                "another-passw0rd",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn env_password_replaces_a_stored_default_and_rejects_weak_values() {
        // First start without the variable stores the default hash.
        let (web_state, outcome) = state_with_password(None).await;
        assert_eq!(outcome, StartupPassword::Default);
        let db = web_state.app_state.db.clone();
        for weak in ["short", DEFAULT_WEB_PASSWORD, "   "] {
            let outcome =
                call_blocking(db.clone(), move |db| apply_startup_password(db, Some(weak)))
                    .await
                    .unwrap();
            assert_eq!(outcome, StartupPassword::Default, "{weak:?}");
        }
        let outcome = call_blocking(db, |db| {
            apply_startup_password(db, Some("container-passw0rd"))
        })
        .await
        .unwrap();
        assert_eq!(outcome, StartupPassword::FromEnv);
    }

    #[test]
    fn bind_host_loopback_detection() {
        for host in ["127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"] {
            assert!(bind_host_is_loopback(host), "{host}");
        }
        for host in ["0.0.0.0", "::", "192.168.1.5", "example.com", ""] {
            assert!(!bind_host_is_loopback(host), "{host}");
        }
    }
}
