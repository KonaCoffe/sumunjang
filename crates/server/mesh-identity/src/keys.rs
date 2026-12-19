use super::*;
use jsonwebtoken::{decode_header, TokenData};
use serde::de::DeserializeOwned;

// ============================================================================
// ES256 signing key ring: one active key signs, retired keys stay in the JWKS and keep verifying
// tokens that were issued before a rotation until their retention window ends.
//
// Persistence (when `--key-dir` is set): `<dir>/<prefix>.pem` is the active private key;
// `<dir>/retired/<prefix>/<kid>.json` holds only the *public* half of each retired key.
// Several instances sharing a key dir pick up a rotation done on one of them via `reload`.
// ============================================================================

/// Derives kid / signing key / verifying key / JWK from a P-256 secret.
pub(crate) fn derive_material(
    prefix: &str,
    secret_key: &p256::SecretKey,
) -> anyhow::Result<(String, EncodingKey, DecodingKey, JwkKey)> {
    let signing_key = SigningKey::from(secret_key);
    let pkcs8_pem = secret_key.to_pkcs8_pem(LineEnding::LF)?;
    let encoding_key = EncodingKey::from_ec_pem(pkcs8_pem.as_bytes())?;

    let encoded_point = signing_key.verifying_key().to_encoded_point(false);
    let x_b64 = URL_SAFE_NO_PAD.encode(encoded_point.x().ok_or_else(|| anyhow::anyhow!("missing x coordinate"))?);
    let y_b64 = URL_SAFE_NO_PAD.encode(encoded_point.y().ok_or_else(|| anyhow::anyhow!("missing y coordinate"))?);
    let decoding_key = DecodingKey::from_ec_components(&x_b64, &y_b64)?;
    let kid = kid_for(prefix, &x_b64, &y_b64);
    let jwk = jwk_for(&kid, x_b64, y_b64);
    Ok((kid, encoding_key, decoding_key, jwk))
}

fn kid_for(prefix: &str, x_b64: &str, y_b64: &str) -> String {
    let thumb = Sha256::digest(format!("{}.{}", x_b64, y_b64).as_bytes());
    format!("{}-{:02x}{:02x}{:02x}{:02x}", prefix, thumb[0], thumb[1], thumb[2], thumb[3])
}

fn jwk_for(kid: &str, x: String, y: String) -> JwkKey {
    JwkKey {
        kty: "EC".to_string(),
        crv: "P-256".to_string(),
        kid: kid.to_string(),
        key_use: "sig".to_string(),
        alg: "ES256".to_string(),
        x,
        y,
    }
}

pub(crate) struct ActiveKey {
    pub kid: String,
    pub encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    pub jwk: JwkKey,
    pub created_at: i64,
}

pub(crate) struct RetiredKey {
    pub kid: String,
    decoding_key: DecodingKey,
    pub jwk: JwkKey,
    pub retired_at: i64,
}

pub(crate) struct KeySet {
    pub active: Arc<ActiveKey>,
    pub retired: Vec<Arc<RetiredKey>>,
}

#[derive(Serialize, Deserialize)]
struct RetiredFile {
    kid: String,
    x: String,
    y: String,
    retired_at: i64,
}

pub(crate) struct KeyRing {
    dir: Option<std::path::PathBuf>,
    prefix: String,
    set: std::sync::RwLock<Arc<KeySet>>,
    rotate_lock: tokio::sync::Mutex<()>,
}

impl KeyRing {
    /// Loads (or creates) the active key and any retired public keys.
    pub fn load(prefix: &str, dir: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let (kid, encoding_key, decoding_key, jwk) = load_or_generate_es256_keypair(prefix, dir)?;
        let created_at = dir
            .and_then(|d| std::fs::metadata(d.join(format!("{}.pem", prefix))).ok())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|| Utc::now().timestamp());
        let active = Arc::new(ActiveKey { kid, encoding_key, decoding_key, jwk, created_at });
        let retired = dir.map(|d| read_retired(d, prefix)).unwrap_or_default();
        Ok(Self {
            dir: dir.map(|d| d.to_path_buf()),
            prefix: prefix.to_string(),
            set: std::sync::RwLock::new(Arc::new(KeySet { active, retired })),
            rotate_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn snapshot(&self) -> Arc<KeySet> {
        self.set.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The key new tokens must be signed with. Hold the returned `Arc` for the whole signing
    /// operation so the `kid` header and the key always belong together.
    pub fn signing(&self) -> Arc<ActiveKey> {
        self.snapshot().active.clone()
    }

    pub fn jwks(&self) -> Vec<JwkKey> {
        let set = self.snapshot();
        let mut keys = vec![set.active.jwk.clone()];
        keys.extend(set.retired.iter().map(|r| r.jwk.clone()));
        keys
    }

    /// Verifies a token with the key its `kid` header names (active or retired). A token without a
    /// `kid` is tried against the active key only; an unknown `kid` is rejected.
    pub fn verify<T: DeserializeOwned>(&self, token: &str, validation: &Validation) -> jsonwebtoken::errors::Result<TokenData<T>> {
        let set = self.snapshot();
        let header = decode_header(token)?;
        let key = match header.kid.as_deref() {
            None => &set.active.decoding_key,
            Some(k) if k == set.active.kid => &set.active.decoding_key,
            Some(k) => match set.retired.iter().find(|r| r.kid == k) {
                Some(r) => &r.decoding_key,
                None => return Err(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat.into()),
            },
        };
        decode::<T>(token, key, validation)
    }

    /// Generates a new active key; the previous one moves to the retired list (public half only).
    /// Returns `(new_kid, old_kid)`.
    pub async fn rotate(&self) -> anyhow::Result<(String, String)> {
        let _guard = self.rotate_lock.lock().await;
        let cur = self.snapshot();
        let secret = p256::SecretKey::from(&SigningKey::random(&mut rand::thread_rng()));
        let (kid, encoding_key, decoding_key, jwk) = derive_material(&self.prefix, &secret)?;
        let now = Utc::now().timestamp();
        let retired_now = Arc::new(RetiredKey {
            kid: cur.active.kid.clone(),
            decoding_key: cur.active.decoding_key.clone(),
            jwk: cur.active.jwk.clone(),
            retired_at: now,
        });

        if let Some(dir) = &self.dir {
            // Public half of the old key first, then atomically swap the private key file.
            write_retired(dir, &self.prefix, &retired_now)?;
            let pem = secret.to_pkcs8_pem(LineEnding::LF)?;
            let pem_path = dir.join(format!("{}.pem", self.prefix));
            let tmp = dir.join(format!("{}.pem.tmp", self.prefix));
            write_private_key_file(&tmp, pem.as_str())?;
            std::fs::rename(&tmp, &pem_path)?;
        }

        let mut retired = cur.retired.clone();
        retired.push(retired_now);
        let next = Arc::new(KeySet {
            active: Arc::new(ActiveKey { kid: kid.clone(), encoding_key, decoding_key, jwk, created_at: now }),
            retired,
        });
        *self.set.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok((kid, cur.active.kid.clone()))
    }

    /// Drops a retired key now (tokens it signed stop verifying). The active key cannot be purged.
    pub async fn purge(&self, kid: &str) -> anyhow::Result<bool> {
        let _guard = self.rotate_lock.lock().await;
        let cur = self.snapshot();
        if !cur.retired.iter().any(|r| r.kid == kid) {
            return Ok(false);
        }
        let retired: Vec<_> = cur.retired.iter().filter(|r| r.kid != kid).cloned().collect();
        *self.set.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(KeySet { active: cur.active.clone(), retired });
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_file(retired_path(dir, &self.prefix, kid));
        }
        Ok(true)
    }

    /// Removes retired keys older than `retention_secs` (0 = keep forever). Returns the purged kids.
    pub async fn purge_expired(&self, retention_secs: u64) -> Vec<String> {
        if retention_secs == 0 {
            return Vec::new();
        }
        let cutoff = Utc::now().timestamp() - retention_secs as i64;
        let expired: Vec<String> = self
            .snapshot()
            .retired
            .iter()
            .filter(|r| r.retired_at <= cutoff)
            .map(|r| r.kid.clone())
            .collect();
        for kid in &expired {
            let _ = self.purge(kid).await;
        }
        expired
    }

    /// Picks up a rotation/purge done by another instance sharing the key dir. Never writes or
    /// generates keys, and keeps the current state if the files are unreadable.
    pub async fn reload(&self) {
        let Some(dir) = &self.dir else { return };
        let _guard = self.rotate_lock.lock().await;
        let cur = self.snapshot();
        let pem_path = dir.join(format!("{}.pem", self.prefix));
        let Some(secret) = std::fs::read_to_string(&pem_path).ok().and_then(|s| p256::SecretKey::from_pkcs8_pem(&s).ok()) else {
            return;
        };
        let Ok((kid, encoding_key, decoding_key, jwk)) = derive_material(&self.prefix, &secret) else { return };
        let retired = read_retired(dir, &self.prefix);
        let same_retired = retired.len() == cur.retired.len()
            && retired.iter().all(|r| cur.retired.iter().any(|c| c.kid == r.kid));
        if kid == cur.active.kid && same_retired {
            return;
        }
        let active = if kid == cur.active.kid {
            cur.active.clone()
        } else {
            let created_at = std::fs::metadata(&pem_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or_else(|| Utc::now().timestamp());
            info!("🔁 Signing key reloaded from key dir: {} -> {}", cur.active.kid, kid);
            Arc::new(ActiveKey { kid, encoding_key, decoding_key, jwk, created_at })
        };
        *self.set.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(KeySet { active, retired });
    }
}

fn retired_dir(dir: &std::path::Path, prefix: &str) -> std::path::PathBuf {
    dir.join("retired").join(prefix)
}

fn retired_path(dir: &std::path::Path, prefix: &str, kid: &str) -> std::path::PathBuf {
    // kid is `<prefix>-<hex>`; keep only filename-safe characters regardless.
    let safe: String = kid.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    retired_dir(dir, prefix).join(format!("{}.json", safe))
}

fn write_retired(dir: &std::path::Path, prefix: &str, key: &RetiredKey) -> anyhow::Result<()> {
    std::fs::create_dir_all(retired_dir(dir, prefix))?;
    let file = RetiredFile { kid: key.kid.clone(), x: key.jwk.x.clone(), y: key.jwk.y.clone(), retired_at: key.retired_at };
    std::fs::write(retired_path(dir, prefix, &key.kid), serde_json::to_vec_pretty(&file)?)?;
    Ok(())
}

fn read_retired(dir: &std::path::Path, prefix: &str) -> Vec<Arc<RetiredKey>> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(retired_dir(dir, prefix)) else { return out };
    for entry in rd.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else { continue };
        let Ok(f) = serde_json::from_slice::<RetiredFile>(&bytes) else { continue };
        // Never trust the stored kid: it must match the key it claims to describe.
        if kid_for(prefix, &f.x, &f.y) != f.kid {
            warn!("ignoring retired key file with mismatched kid: {}", entry.path().display());
            continue;
        }
        let Ok(decoding_key) = DecodingKey::from_ec_components(&f.x, &f.y) else { continue };
        let jwk = jwk_for(&f.kid, f.x, f.y);
        out.push(Arc::new(RetiredKey { kid: f.kid, decoding_key, jwk, retired_at: f.retired_at }));
    }
    out.sort_by_key(|r| r.retired_at);
    out
}

// ---- admin API ---------------------------------------------------------------------------------

pub(crate) async fn list_keys_handler(State(state): State<Arc<AppState>>) -> Response {
    let retention = state.db.current_config().jwt_issuer.retired_key_retention_secs;
    let set = state.keys.snapshot();
    let retired: Vec<Value> = set
        .retired
        .iter()
        .map(|r| {
            json!({
                "kid": r.kid,
                "retired_at": r.retired_at,
                "expires_at": if retention == 0 { Value::Null } else { json!(r.retired_at + retention as i64) },
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "active": { "kid": set.active.kid, "created_at": set.active.created_at },
            "retired": retired,
            "retired_key_retention_secs": retention,
            "persistent": state.keys_persistent,
        })),
    )
        .into_response()
}

pub(crate) async fn rotate_key_handler(State(state): State<Arc<AppState>>) -> Response {
    match state.keys.rotate().await {
        Ok((new_kid, old_kid)) => {
            state.db.log_audit("KEY_ROTATED", "ADMIN", &new_kid, &format!("previous={}", old_kid));
            (StatusCode::OK, Json(json!({ "status": "ok", "active_kid": new_kid, "retired_kid": old_kid }))).into_response()
        }
        Err(e) => {
            warn!("key rotation failed: {}", e);
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "키 교체에 실패했습니다. 서버 로그를 확인하세요.")
        }
    }
}

pub(crate) async fn purge_key_handler(State(state): State<Arc<AppState>>, Path(kid): Path<String>) -> Response {
    match state.keys.purge(&kid).await {
        Ok(true) => {
            state.db.log_audit("KEY_PURGED", "ADMIN", &kid, "manual");
            (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
        }
        Ok(false) => oauth_error(StatusCode::NOT_FOUND, "not_found", "폐기 대기 중인 해당 kid가 없습니다(활성 키는 폐기할 수 없습니다)."),
        Err(e) => {
            warn!("key purge failed: {}", e);
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "키 폐기에 실패했습니다.")
        }
    }
}

/// Background upkeep: pick up rotations from other instances and drop expired retired keys.
pub(crate) fn spawn_key_maintenance(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            if state.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            state.keys.reload().await;
            let retention = state.db.current_config().jwt_issuer.retired_key_retention_secs;
            for kid in state.keys.purge_expired(retention).await {
                state.db.log_audit("KEY_PURGED", "SYSTEM", &kid, "retention elapsed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct C {
        sub: String,
        exp: usize,
    }

    fn sign(ring: &KeyRing, sub: &str) -> String {
        let k = ring.signing();
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(k.kid.clone());
        let exp = (Utc::now().timestamp() + 600) as usize;
        encode(&h, &C { sub: sub.into(), exp }, &k.encoding_key).unwrap()
    }

    fn validation() -> Validation {
        let mut v = Validation::new(Algorithm::ES256);
        v.validate_aud = false;
        v
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sumunjang-keys-{}-{}", tag, Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn rotation_keeps_old_tokens_valid_and_signs_with_new_key() {
        let ring = KeyRing::load("test-es256", None).unwrap();
        let old_kid = ring.signing().kid.clone();
        let old_token = sign(&ring, "a");
        let (new_kid, prev) = ring.rotate().await.unwrap();
        assert_eq!(prev, old_kid);
        assert_ne!(new_kid, old_kid);
        assert_eq!(ring.signing().kid, new_kid);
        assert!(ring.verify::<C>(&old_token, &validation()).is_ok(), "pre-rotation token must still verify");
        assert!(ring.verify::<C>(&sign(&ring, "b"), &validation()).is_ok());
        let kids: Vec<_> = ring.jwks().into_iter().map(|k| k.kid).collect();
        assert_eq!(kids, vec![new_kid, old_kid]);
    }

    #[tokio::test]
    async fn purge_revokes_old_tokens_but_never_the_active_key() {
        let ring = KeyRing::load("test-es256", None).unwrap();
        let old_token = sign(&ring, "a");
        let (new_kid, old_kid) = ring.rotate().await.unwrap();
        assert!(!ring.purge(&new_kid).await.unwrap(), "active key must not be purgeable");
        assert!(ring.purge(&old_kid).await.unwrap());
        assert!(ring.verify::<C>(&old_token, &validation()).is_err());
        assert_eq!(ring.jwks().len(), 1);
    }

    #[tokio::test]
    async fn unknown_kid_is_rejected_even_with_a_valid_signature_elsewhere() {
        let a = KeyRing::load("test-es256", None).unwrap();
        let b = KeyRing::load("test-es256", None).unwrap();
        assert!(a.verify::<C>(&sign(&b, "x"), &validation()).is_err());
    }

    #[tokio::test]
    async fn retention_purges_only_expired_retired_keys() {
        let ring = KeyRing::load("test-es256", None).unwrap();
        ring.rotate().await.unwrap();
        assert!(ring.purge_expired(0).await.is_empty(), "0 = keep forever");
        assert!(ring.purge_expired(3600).await.is_empty(), "fresh retired key is within retention");
        // Backdate the retired key past the window.
        {
            let cur = ring.snapshot();
            let old = &cur.retired[0];
            let aged = Arc::new(RetiredKey { kid: old.kid.clone(), decoding_key: old.decoding_key.clone(), jwk: old.jwk.clone(), retired_at: 1 });
            *ring.set.write().unwrap() = Arc::new(KeySet { active: cur.active.clone(), retired: vec![aged] });
        }
        assert_eq!(ring.purge_expired(3600).await.len(), 1);
        assert_eq!(ring.jwks().len(), 1);
    }

    #[tokio::test]
    async fn rotation_persists_and_other_instances_reload_it() {
        let dir = tmp_dir("persist");
        let a = KeyRing::load("test-es256", Some(&dir)).unwrap();
        let b = KeyRing::load("test-es256", Some(&dir)).unwrap();
        assert_eq!(a.signing().kid, b.signing().kid);
        let old_token = sign(&a, "a");
        let (new_kid, old_kid) = a.rotate().await.unwrap();

        // Restart: a fresh load sees the new active key and the retired public key.
        let restarted = KeyRing::load("test-es256", Some(&dir)).unwrap();
        assert_eq!(restarted.signing().kid, new_kid);
        assert!(restarted.verify::<C>(&old_token, &validation()).is_ok());

        // Instance b has not noticed yet; after reload it signs with the new key and still verifies old tokens.
        assert_eq!(b.signing().kid, old_kid);
        b.reload().await;
        assert_eq!(b.signing().kid, new_kid);
        assert!(b.verify::<C>(&old_token, &validation()).is_ok());
        assert!(b.verify::<C>(&sign(&a, "n"), &validation()).is_ok());

        // Purge on one instance disappears from the other after reload; only public data lives in retired/.
        assert!(a.purge(&old_kid).await.unwrap());
        b.reload().await;
        assert!(b.verify::<C>(&old_token, &validation()).is_err());
        let leftovers = std::fs::read_dir(retired_dir(&dir, "test-es256")).map(|d| d.count()).unwrap_or(0);
        assert_eq!(leftovers, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tampered_retired_file_is_ignored() {
        let dir = tmp_dir("tamper");
        let ring = KeyRing::load("test-es256", Some(&dir)).unwrap();
        let (_, old_kid) = ring.rotate().await.unwrap();
        let path = retired_path(&dir, "test-es256", &old_kid);
        let mut f: RetiredFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        f.kid = "test-es256-deadbeef".into();
        std::fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(read_retired(&dir, "test-es256").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
