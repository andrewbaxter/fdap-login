use {
    http::Uri,
    schemars::JsonSchema,
    serde::{
        Deserialize,
        Serialize,
    },
    std::{
        borrow::Cow,
        net::SocketAddr,
        path::PathBuf,
    },
};

pub struct SerdeUrl(pub Uri);

impl JsonSchema for SerdeUrl {
    fn schema_name() -> Cow<'static, str> {
        return Cow::Borrowed("Url");
    }

    fn json_schema(gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        return String::json_schema(gen);
    }
}

impl Serialize for SerdeUrl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer {
        return http_serde::uri::serialize(&self.0, serializer);
    }
}

impl<'d> Deserialize<'d> for SerdeUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'d> {
        return Ok(Self(http_serde::uri::deserialize(deserializer)?));
    }
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct Config {
    /// Socket address to bind to
    pub bind_addr: SocketAddr,
    /// The URL clients use to reach this server, as seen from the internet (including
    /// scheme and any path prefix added by a reverse proxy). This is used as the OIDC
    /// issuer and for all URLs returned to clients. Example: `https://login.example.org`
    pub public_base_url: SerdeUrl,
    /// Base URL of FDAP server
    pub fdap_base_url: SerdeUrl,
    /// Token for accessing FDAP server
    pub fdap_token: String,
    /// Path to dir containing additional assets for login screen: `style.css`,
    /// `script.js`
    #[serde(default)]
    pub static_dir: Option<PathBuf>,
    /// Addresses (or CIDR ranges) of reverse proxies in front of this server.
    /// `Forwarded`/`X-Forwarded-For` headers are only trusted when the connection
    /// comes from one of these addresses. Used for rate limiting login attempts by
    /// client IP. If empty, the direct peer address is always used.
    #[serde(default)]
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Path to the file holding the ID token signing key (PEM, PKCS#8). If the file
    /// doesn't exist a new key is generated and written there. If unset, a new key
    /// is generated at each start, which invalidates all outstanding tokens on
    /// restart.
    #[serde(default)]
    pub jwt_key_path: Option<PathBuf>,
    /// Maximum number of login attempts per client IP per minute.
    #[serde(default = "default_login_attempts_per_minute")]
    pub login_attempts_per_minute: u32,
    #[serde(default)]
    pub debug: bool,
}

fn default_login_attempts_per_minute() -> u32 {
    return 5;
}
