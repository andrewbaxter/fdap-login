use {
    crate::interface,
    loga::Log,
    moka::future::Cache,
    openidconnect::{
        core::CoreEdDsaPrivateSigningKey,
        Nonce,
    },
    std::{
        net::IpAddr,
        path::PathBuf,
        sync::Arc,
        time::Duration,
    },
};

pub const SESSION_IDLE: Duration = Duration::from_secs(60 * 60 * 24 * 90);
pub const AUTHORIZATION_CODE_TTL: Duration = Duration::from_secs(60);
pub const CSRF_TTL: Duration = Duration::from_secs(60 * 30);
pub const MAX_BODY: usize = 64 * 1024;

pub struct Session {
    pub user_id: String,
    /// The password hash at login time. Sessions are invalidated when this changes
    /// (i.e. password change).
    pub password: String,
}

pub struct AuthorizationCodeData {
    pub nonce: Option<Nonce>,
    pub client_id: String,
    pub redirect_uri: String,
    /// S256 code challenge string
    pub pkce: Option<String>,
    pub session: Arc<Session>,
}

pub struct State {
    pub log: Log,
    /// Absolute, no trailing slash. Kept as a string because `http::Uri` always
    /// renders an empty path as `/`.
    pub public_base_url: String,
    /// Absolute path.
    pub static_dir: Option<PathBuf>,
    pub fdap: fdap::Client,
    pub trusted_proxies: Vec<ipnet::IpNet>,
    pub sessions: Cache<String, Arc<Session>>,
    pub authorization_codes: Cache<String, Arc<AuthorizationCodeData>>,
    /// Keys are CSRF tokens handed out with the login form.
    pub csrf_tokens: Cache<String, ()>,
    pub authorize_ratelimit: governor::DefaultKeyedRateLimiter<IpAddr>,
    pub jwt_key: CoreEdDsaPrivateSigningKey,
    /// A valid PHC hash of a random password, verified against when a login names a
    /// nonexistent user so the response time doesn't reveal user existence.
    pub dummy_password: String,
}

impl State {
    pub async fn get_user(&self, user_id: &str) -> Result<Option<interface::fdap::User>, loga::Error> {
        return get_fdap_json(&self.fdap, |limits| self.fdap.user_get(limits, user_id, ["fdap-login"])).await;
    }

    pub async fn get_client(&self, client_id: &str) -> Result<Option<interface::fdap::Client>, loga::Error> {
        return get_fdap_json(&self.fdap, |limits| self.fdap.get(limits, ["fdap-login", "clients", client_id])).await;
    }
}

async fn get_fdap_json<
    T: serde::de::DeserializeOwned,
    F: std::future::Future<Output = Result<Option<serde_json::Value>, fdap::Error>>,
>(_fdap: &fdap::Client, f: impl FnOnce(htwrap::htreq::Limits) -> F) -> Result<Option<T>, loga::Error> {
    let limits = htwrap::htreq::Limits {
        read_body_size: 10000,
        ..Default::default()
    };
    let v = match f(limits).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(None),
        Err(e) => {
            // The fdap client reports a missing path as an error; treat it (and any other
            // lookup failure) as "not found".
            return Err(loga::err(e.to_string()));
        },
    };
    return Ok(Some(serde_json::from_value::<T>(v).map_err(|e| loga::err(e.to_string()))?));
}
