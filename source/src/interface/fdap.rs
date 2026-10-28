use {
    schemars::JsonSchema,
    serde::{
        Deserialize,
        Serialize,
    },
};

/// Stored in FDAP at `/user/USERNAME/fdap-login`.
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct User {
    /// Password hash in PHC format:
    /// https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md
    pub password: String,
}

/// An OIDC relying party. Stored in FDAP at `/fdap-login/clients/CLIENT_ID`.
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct Client {
    /// Allowed redirect URIs. The `redirect_uri` in authorization requests must
    /// exactly match one of these.
    pub redirect_uris: Vec<String>,
    /// The client secret, used to authenticate the client at the token endpoint
    /// (via HTTP basic auth or `client_secret` in the form body). If absent, this is
    /// a public client and PKCE (S256) is required instead.
    #[serde(default)]
    pub secret: Option<String>,
}
