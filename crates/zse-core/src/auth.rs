//! Single atomic `ConnectionAuthState`, HMAC-SHA256 rotating `resume_token`,
//! and fail-closed `RevocationStore` (ADR-0004 & Threat Model T-01, T-02, T-19).

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningSecret(Vec<u8>);

impl SigningSecret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn sign(&self, payload: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC key");
        mac.update(payload);
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    pub fn verify(&self, payload: &[u8], expected: &[u8]) -> bool {
        if expected.len() != 32 {
            return false;
        }
        let actual = self.sign(payload);
        bool::from(actual.ct_eq(expected))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClaims {
    pub tenant_id: String,
    pub subject_id: String,
    pub session_id: String,
    pub scopes: Vec<String>,
    pub jti: String,
    pub exp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeTokenClaims {
    pub tenant_id: String,
    pub session_id: String,
    pub subject_id: String,
    pub run_scope_hash: String,
    pub jti: String,
    pub exp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MalformedToken,
    BadSignature,
    Expired,
    Revoked,
    RevocationFeedStale,
    IdentityMismatch,
    AuthGenMismatch,
    ResumeTokenReplayed,
}

/// Fail-closed revocation store with staleness watchdog (Threat T-19).
#[derive(Debug)]
pub struct RevocationStore {
    revoked_sessions: Mutex<HashSet<String>>,
    revoked_jtis: Mutex<HashSet<String>>,
    used_resume_jtis: Mutex<HashMap<String, u64>>,
    revocation_version: AtomicU64,
    last_feed_heartbeat_ms: AtomicU64,
    max_staleness_ms: u64,
}

impl RevocationStore {
    pub fn new(max_staleness_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            revoked_sessions: Mutex::new(HashSet::new()),
            revoked_jtis: Mutex::new(HashSet::new()),
            used_resume_jtis: Mutex::new(HashMap::new()),
            revocation_version: AtomicU64::new(1),
            last_feed_heartbeat_ms: AtomicU64::new(now_unix_ms()),
            max_staleness_ms: max_staleness_secs * 1000,
        })
    }

    #[inline]
    pub fn version(&self) -> u64 {
        self.revocation_version.load(Ordering::Acquire)
    }

    pub fn heartbeat_feed(&self) {
        self.last_feed_heartbeat_ms
            .store(now_unix_ms(), Ordering::Relaxed);
    }

    /// Test hook to simulate a partitioned/stale revocation feed (T-19 chaos test).
    pub fn set_last_feed_heartbeat_ms(&self, ts_ms: u64) {
        self.last_feed_heartbeat_ms.store(ts_ms, Ordering::Relaxed);
    }

    pub fn check_feed_fresh(&self) -> Result<(), AuthError> {
        let now = now_unix_ms();
        let last = self.last_feed_heartbeat_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) > self.max_staleness_ms {
            return Err(AuthError::RevocationFeedStale);
        }
        Ok(())
    }

    pub fn revoke_session(&self, session_id: &str) {
        self.revoked_sessions
            .lock()
            .expect("revoked_sessions")
            .insert(session_id.to_string());
        self.revocation_version.fetch_add(1, Ordering::Release);
    }

    pub fn revoke_jti(&self, jti: &str) {
        self.revoked_jtis
            .lock()
            .expect("revoked_jtis")
            .insert(jti.to_string());
        self.revocation_version.fetch_add(1, Ordering::Release);
    }

    pub fn is_revoked(&self, session_id: &str, jti: &str) -> Result<bool, AuthError> {
        self.check_feed_fresh()?;
        if self
            .revoked_sessions
            .lock()
            .expect("revoked_sessions")
            .contains(session_id)
        {
            return Ok(true);
        }
        if self
            .revoked_jtis
            .lock()
            .expect("revoked_jtis")
            .contains(jti)
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Single-use resume token `jti` redemption (prevents concurrent/replay reuse).
    pub fn consume_resume_jti(&self, jti: &str, exp_ms: u64) -> Result<(), AuthError> {
        self.check_feed_fresh()?;
        let now = now_unix_ms();
        let mut map = self.used_resume_jtis.lock().expect("used_resume_jtis");
        map.retain(|_, exp| *exp > now);
        if map.contains_key(jti) {
            return Err(AuthError::ResumeTokenReplayed);
        }
        map.insert(jti.to_string(), exp_ms);
        Ok(())
    }
}

pub struct AuthService {
    secret: SigningSecret,
    revocations: Arc<RevocationStore>,
}

impl AuthService {
    pub fn new(secret: Vec<u8>, revocations: Arc<RevocationStore>) -> Arc<Self> {
        Arc::new(Self {
            secret: SigningSecret::new(secret),
            revocations,
        })
    }

    pub fn revocations(&self) -> &Arc<RevocationStore> {
        &self.revocations
    }

    /// Mint a signed compact token `<hex-json>.<hex-hmac>` (no external base64 dep needed).
    pub fn mint_session_token(&self, claims: &SessionClaims) -> String {
        let json = serde_json::to_vec(claims).expect("serialize claims");
        let sig = self.secret.sign(&json);
        format!("{}.{}", hex_encode(&json), hex_encode(&sig))
    }

    pub fn verify_session_token(&self, raw_token: &str) -> Result<SessionClaims, AuthError> {
        let mut buf = raw_token.to_string();
        let res = self.verify_session_token_inner(&buf);
        buf.zeroize();
        res
    }

    fn verify_session_token_inner(&self, token: &str) -> Result<SessionClaims, AuthError> {
        let (p_hex, s_hex) = token.split_once('.').ok_or(AuthError::MalformedToken)?;
        let payload = hex_decode(p_hex).ok_or(AuthError::MalformedToken)?;
        let sig = hex_decode(s_hex).ok_or(AuthError::MalformedToken)?;
        if !self.secret.verify(&payload, &sig) {
            return Err(AuthError::BadSignature);
        }
        let claims: SessionClaims =
            serde_json::from_slice(&payload).map_err(|_| AuthError::MalformedToken)?;
        if claims.exp_ms <= now_unix_ms() {
            return Err(AuthError::Expired);
        }
        if self
            .revocations
            .is_revoked(&claims.session_id, &claims.jti)?
        {
            return Err(AuthError::Revoked);
        }
        Ok(claims)
    }

    pub fn mint_resume_token(&self, claims: &ResumeTokenClaims) -> String {
        let json = serde_json::to_vec(claims).expect("serialize resume claims");
        let sig = self.secret.sign(&json);
        format!("rt_{}.{}", hex_encode(&json), hex_encode(&sig))
    }

    /// Verify rotating `resume_token` alongside an ALREADY authenticated session credential.
    pub fn verify_and_consume_resume_token(
        &self,
        raw: &str,
        session: &SessionClaims,
    ) -> Result<ResumeTokenClaims, AuthError> {
        let stripped = raw.strip_prefix("rt_").ok_or(AuthError::MalformedToken)?;
        let (p_hex, s_hex) = stripped.split_once('.').ok_or(AuthError::MalformedToken)?;
        let payload = hex_decode(p_hex).ok_or(AuthError::MalformedToken)?;
        let sig = hex_decode(s_hex).ok_or(AuthError::MalformedToken)?;
        if !self.secret.verify(&payload, &sig) {
            return Err(AuthError::BadSignature);
        }
        let claims: ResumeTokenClaims =
            serde_json::from_slice(&payload).map_err(|_| AuthError::MalformedToken)?;
        if claims.exp_ms <= now_unix_ms() {
            return Err(AuthError::Expired);
        }
        if claims.tenant_id != session.tenant_id
            || claims.session_id != session.session_id
            || claims.subject_id != session.subject_id
        {
            return Err(AuthError::IdentityMismatch);
        }
        self.revocations
            .consume_resume_jti(&claims.jti, claims.exp_ms)?;
        Ok(claims)
    }
}

/// Single atomic commit point for per-connection authentication & revocation (ADR-0004).
pub struct ConnectionAuthState {
    pub connection_id: String,
    pub connection_gen: u64,
    inner: Mutex<AuthSnapshot>,
    revoked_flag: AtomicBool,
    expired_flag: AtomicBool,
    expires_at_ms: AtomicU64,
    last_checked_rev_ver: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct AuthSnapshot {
    pub claims: SessionClaims,
    pub auth_gen: u64,
}

#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    pub new_auth_gen: u64,
    pub new_expires_at_ms: u64,
    pub new_scopes: Vec<String>,
}

impl ConnectionAuthState {
    pub fn new(connection_id: String, connection_gen: u64, claims: SessionClaims) -> Arc<Self> {
        let exp = claims.exp_ms;
        Arc::new(Self {
            connection_id,
            connection_gen,
            inner: Mutex::new(AuthSnapshot {
                claims,
                auth_gen: 1,
            }),
            revoked_flag: AtomicBool::new(false),
            expired_flag: AtomicBool::new(false),
            expires_at_ms: AtomicU64::new(exp),
            last_checked_rev_ver: AtomicU64::new(0),
        })
    }

    pub fn snapshot(&self) -> AuthSnapshot {
        self.inner.lock().expect("auth state").clone()
    }

    /// Zero-contention write-boundary gate checked right before socket write (ADR-0004).
    /// Acquires mutexes ONLY when `RevocationStore::version()` advances (instant invalidation on revoke!).
    #[inline]
    pub fn check_write_boundary(&self, revocations: &RevocationStore) -> Result<(), AuthError> {
        if self.revoked_flag.load(Ordering::Acquire) {
            return Err(AuthError::Revoked);
        }
        if self.expired_flag.load(Ordering::Acquire) {
            return Err(AuthError::Expired);
        }
        revocations.check_feed_fresh()?;
        if self.expires_at_ms.load(Ordering::Acquire) <= now_unix_ms() {
            self.expired_flag.store(true, Ordering::Release);
            return Err(AuthError::Expired);
        }
        let cur_ver = revocations.version();
        if self.last_checked_rev_ver.load(Ordering::Acquire) != cur_ver {
            let snap = self.inner.lock().expect("auth state").clone();
            if revocations.is_revoked(&snap.claims.session_id, &snap.claims.jti)? {
                self.revoked_flag.store(true, Ordering::Release);
                return Err(AuthError::Revoked);
            }
            self.last_checked_rev_ver.store(cur_ver, Ordering::Release);
        }
        Ok(())
    }

    pub fn force_revoke(&self) {
        self.revoked_flag.store(true, Ordering::Release);
    }

    /// Single atomic commit point for `auth.refresh`:
    /// Revocation ALWAYS wins over an in-flight refresh; identity cannot switch;
    /// auth_gen must match; returns updated scopes so caller immediately detaches shrunk streams.
    pub fn commit_refresh(
        &self,
        auth_service: &AuthService,
        raw_new_token: &str,
        expected_auth_gen: u64,
    ) -> Result<RefreshOutcome, AuthError> {
        let verified = auth_service.verify_session_token(raw_new_token)?;

        let mut guard = self.inner.lock().expect("auth commit mutex");
        if self.revoked_flag.load(Ordering::Acquire) {
            return Err(AuthError::Revoked);
        }
        // Re-check revocation INSIDE commit lock so concurrent logout ALWAYS wins!
        if auth_service
            .revocations()
            .is_revoked(&guard.claims.session_id, &guard.claims.jti)?
            || auth_service
                .revocations()
                .is_revoked(&verified.session_id, &verified.jti)?
        {
            self.revoked_flag.store(true, Ordering::Release);
            return Err(AuthError::Revoked);
        }
        if guard.auth_gen != expected_auth_gen {
            return Err(AuthError::AuthGenMismatch);
        }
        if verified.tenant_id != guard.claims.tenant_id
            || verified.subject_id != guard.claims.subject_id
            || verified.session_id != guard.claims.session_id
        {
            return Err(AuthError::IdentityMismatch);
        }

        guard.auth_gen += 1;
        guard.claims = verified.clone();
        self.expires_at_ms.store(verified.exp_ms, Ordering::Release);
        self.expired_flag.store(false, Ordering::Release);
        self.last_checked_rev_ver
            .store(auth_service.revocations().version(), Ordering::Release);

        Ok(RefreshOutcome {
            new_auth_gen: guard.auth_gen,
            new_expires_at_ms: verified.exp_ms,
            new_scopes: verified.scopes,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[allow(clippy::manual_is_multiple_of)]
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}
