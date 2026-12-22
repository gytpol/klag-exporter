//! AWS MSK IAM authentication (SASL/OAUTHBEARER with SigV4-signed tokens).
//!
//! rust-rdkafka only answers librdkafka's token-refresh requests from the
//! thread that polls a client's main queue. The exporter's `AdminClient` and
//! metadata `BaseConsumer` are never polled that way, so their first token
//! request would never be answered and every broker call would time out.
//!
//! Instead, this module pushes tokens into librdkafka directly with
//! `rd_kafka_oauthbearer_set_token`: once when a client is registered (right
//! after it is created, before it is used) and again from a background thread
//! whenever the cached token is close to expiry. Clients are tracked through
//! `Weak` references, so a recycled or dropped client simply falls out of the
//! registry and is never touched after it is freed.
//!
//! Credentials come from the default AWS provider chain (environment, web
//! identity / IRSA, EKS Pod Identity, instance profile, ...). Tokens are valid
//! for 15 minutes and are refreshed once less than [`REFRESH_MARGIN`] remains.

use crate::error::{KlagError, Result};
use aws_types::region::Region;
use rdkafka::admin::AdminClient;
use rdkafka::bindings::{rd_kafka_oauthbearer_set_token, rd_kafka_resp_err_t, rd_kafka_t};
use rdkafka::client::DefaultClientContext;
use rdkafka::consumer::{BaseConsumer, Consumer};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// Refresh the token once less than this much of its lifetime remains.
const REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);
/// How often the background thread checks whether a refresh is due.
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound for one signing attempt (credential lookup + SigV4).
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);
/// MSK ignores the principal name, but librdkafka requires a non-empty one.
const PRINCIPAL: &str = "klag-exporter";

enum Registered {
    Admin(Weak<AdminClient<DefaultClientContext>>),
    Consumer(Weak<BaseConsumer>),
}

#[derive(Clone)]
struct Token {
    value: String,
    expires_at_ms: i64,
}

impl Token {
    fn needs_refresh(&self) -> bool {
        self.expires_at_ms - now_ms() < i64::try_from(REFRESH_MARGIN.as_millis()).unwrap_or(0)
    }
}

#[derive(Default)]
struct State {
    token: Option<Token>,
    clients: Vec<Registered>,
}

/// Token source and client registry for one Kafka cluster.
pub struct MskIamAuth {
    cluster: String,
    region: Region,
    state: Mutex<State>,
}

impl MskIamAuth {
    /// Create the authenticator and start its refresh thread. The thread
    /// holds only a `Weak` reference and exits once the authenticator is
    /// dropped.
    pub fn new(cluster: &str, region: String) -> Arc<Self> {
        let auth = Arc::new(Self {
            cluster: cluster.to_string(),
            region: Region::new(region),
            state: Mutex::new(State::default()),
        });

        let weak = Arc::downgrade(&auth);
        let thread_name = format!("msk-iam-{cluster}");
        std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || refresh_loop(&weak))
            .expect("failed to spawn MSK IAM token refresh thread");

        info!(cluster = %auth.cluster, region = %auth.region, "MSK IAM authentication enabled");
        auth
    }

    /// Give a newly created admin client a token and keep it refreshed.
    pub fn register_admin(&self, admin: &Arc<AdminClient<DefaultClientContext>>) -> Result<()> {
        self.register(
            admin.inner().native_ptr(),
            Registered::Admin(Arc::downgrade(admin)),
        )
    }

    /// Give a newly created consumer a token and keep it refreshed.
    pub fn register_consumer(&self, consumer: &Arc<BaseConsumer>) -> Result<()> {
        self.register(
            consumer.client().native_ptr(),
            Registered::Consumer(Arc::downgrade(consumer)),
        )
    }

    fn register(&self, ptr: *mut rd_kafka_t, entry: Registered) -> Result<()> {
        let mut state = self.lock();
        let token = self.current_token(&mut state)?;
        // SAFETY: the caller holds a strong reference to the client for the
        // duration of this call, so `ptr` is valid.
        unsafe { set_token(ptr, &token) }?;
        state.clients.retain(is_alive);
        state.clients.push(entry);
        Ok(())
    }

    /// Return the cached token, signing a new one if it is missing or close
    /// to expiry.
    fn current_token(&self, state: &mut State) -> Result<Token> {
        if let Some(token) = state.token.as_ref().filter(|t| !t.needs_refresh()) {
            return Ok(token.clone());
        }
        let token = sign(&self.region)?;
        debug!(cluster = %self.cluster, expires_at_ms = token.expires_at_ms, "Signed new MSK IAM token");
        state.token = Some(token.clone());
        Ok(token)
    }

    /// Refresh the token if due and hand it to every live client.
    fn refresh(&self) {
        let mut state = self.lock();
        if !state.token.as_ref().is_none_or(Token::needs_refresh) {
            return;
        }
        let token = match self.current_token(&mut state) {
            Ok(t) => t,
            Err(e) => {
                warn!(cluster = %self.cluster, error = %e, "MSK IAM token refresh failed; will retry");
                return;
            }
        };
        state.clients.retain(is_alive);
        for entry in &state.clients {
            // Upgrading keeps the client alive while its pointer is used.
            let result = match entry {
                Registered::Admin(w) => w
                    .upgrade()
                    .map(|a| unsafe { set_token(a.inner().native_ptr(), &token) }),
                Registered::Consumer(w) => w
                    .upgrade()
                    .map(|c| unsafe { set_token(c.client().native_ptr(), &token) }),
            };
            if let Some(Err(e)) = result {
                warn!(cluster = %self.cluster, error = %e, "Failed to hand refreshed MSK IAM token to a client");
            }
        }
        debug!(cluster = %self.cluster, clients = state.clients.len(), "Refreshed MSK IAM token");
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for MskIamAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MskIamAuth")
            .field("cluster", &self.cluster)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

fn refresh_loop(auth: &Weak<MskIamAuth>) {
    loop {
        std::thread::sleep(CHECK_INTERVAL);
        match auth.upgrade() {
            Some(a) => a.refresh(),
            None => return,
        }
    }
}

fn is_alive(entry: &Registered) -> bool {
    match entry {
        Registered::Admin(w) => w.strong_count() > 0,
        Registered::Consumer(w) => w.strong_count() > 0,
    }
}

/// Sign a token. Runs on a short-lived thread with its own runtime so it can
/// be called from anywhere: inside or outside a Tokio runtime, of any flavor.
fn sign(region: &Region) -> Result<Token> {
    let region = region.clone();
    let result = std::thread::scope(|s| {
        s.spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to build runtime: {e}"))?;
            rt.block_on(async {
                tokio::time::timeout(
                    SIGN_TIMEOUT,
                    aws_msk_iam_sasl_signer::generate_auth_token(region),
                )
                .await
                .map_err(|_| format!("signing timed out after {SIGN_TIMEOUT:?}"))?
                .map_err(|e| e.to_string())
            })
        })
        .join()
        .unwrap_or_else(|_| Err("signing thread panicked".to_string()))
    });

    result
        .map(|(value, expires_at_ms)| Token {
            value,
            expires_at_ms,
        })
        .map_err(|e| KlagError::Config(format!("MSK IAM token generation failed: {e}")))
}

/// Hand `token` to librdkafka.
///
/// # Safety
/// `rk` must point to a live librdkafka client.
unsafe fn set_token(rk: *mut rd_kafka_t, token: &Token) -> Result<()> {
    let value = CString::new(token.value.as_str())
        .map_err(|_| KlagError::Config("MSK IAM token contains a NUL byte".to_string()))?;
    let principal = CString::new(PRINCIPAL).expect("static principal has no NUL");
    let mut errstr = [0 as c_char; 512];

    let err = rd_kafka_oauthbearer_set_token(
        rk,
        value.as_ptr(),
        token.expires_at_ms,
        principal.as_ptr(),
        std::ptr::null_mut(),
        0,
        errstr.as_mut_ptr(),
        errstr.len(),
    );

    if err == rd_kafka_resp_err_t::RD_KAFKA_RESP_ERR_NO_ERROR {
        Ok(())
    } else {
        let msg = CStr::from_ptr(errstr.as_ptr())
            .to_string_lossy()
            .into_owned();
        Err(KlagError::Config(format!(
            "librdkafka rejected the MSK IAM token ({err:?}): {msg}"
        )))
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_needs_refresh_near_expiry() {
        let fresh = Token {
            value: String::new(),
            expires_at_ms: now_ms() + 15 * 60 * 1000,
        };
        assert!(!fresh.needs_refresh());

        let stale = Token {
            value: String::new(),
            expires_at_ms: now_ms() + 60 * 1000,
        };
        assert!(stale.needs_refresh());
    }
}
