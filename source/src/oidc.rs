use {
    crate::{
        state::{
            AuthorizationCodeData,
            Session,
            State,
            MAX_BODY,
            SESSION_IDLE,
        },
        userside::{
            build_cookie,
            check_login,
            get_cookie,
            show_login,
            show_message,
            CheckLoginRes,
            COOKIE_SESSION,
        },
        util::{
            client_ip,
            constant_time_eq,
            random_token,
        },
    },
    base64::Engine,
    chrono::Utc,
    flowcontrol::shed,
    http::{
        header::{
            AUTHORIZATION,
            CACHE_CONTROL,
            CONTENT_TYPE,
            LOCATION,
            PRAGMA,
            SET_COOKIE,
            WWW_AUTHENTICATE,
        },
        Method,
        Response,
        StatusCode,
    },
    http_body_util::{
        BodyExt,
        Limited,
    },
    htwrap::{
        handler,
        htserve::{
            handler::{
                Handler,
                HandlerArgs,
            },
            responses::{
                body_empty,
                body_full,
                response_200_json,
                Body,
            },
        },
    },
    hyper::body::Bytes,
    loga::ea,
    openidconnect::{
        core::{
            CoreIdToken,
            CoreJwsSigningAlgorithm,
        },
        Audience,
        EmptyAdditionalClaims,
        IdTokenClaims,
        IssuerUrl,
        Nonce,
        PkceCodeChallenge,
        PkceCodeVerifier,
        PrivateSigningKey,
        StandardClaims,
        SubjectIdentifier,
    },
    serde::{
        Deserialize,
        Serialize,
    },
    serde_json::json,
    std::{
        collections::BTreeMap,
        sync::Arc,
    },
};

const JWS_SIGNING_ALG: CoreJwsSigningAlgorithm = CoreJwsSigningAlgorithm::EdDsa;
const PATH_AUTHORIZE: &str = "oidc/authorize";
const PATH_JWKS: &str = "oidc/jwks";
const PATH_TOKEN: &str = "oidc/token";
const PATH_LOGOUT: &str = "oidc/logout";

/// Read a request body, capped at `MAX_BODY`.
async fn read_body(body: hyper::body::Incoming) -> Result<Bytes, loga::Error> {
    return Ok(
        Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| loga::err(format!("Error reading request body: {}", e)))?
            .to_bytes(),
    );
}

/// Append query parameters to a URL that may or may not already have a query.
fn append_query(url: &str, params: &impl Serialize) -> String {
    let sep = if url.contains('?') {
        "&"
    } else {
        "?"
    };
    return format!("{}{}{}", url, sep, serde_urlencoded::to_string(params).unwrap());
}

fn redirect(url: String, cookies: Vec<String>) -> Response<Body> {
    let mut resp = Response::builder().status(StatusCode::SEE_OTHER).header(LOCATION, url).header(CACHE_CONTROL, "no-store");
    for c in cookies {
        resp = resp.header(SET_COOKIE, c);
    }
    return resp.body(body_empty()).unwrap();
}

/// Look up the session for the request's cookie, confirming it's still valid (the
/// user still exists and their password hasn't changed since login).
async fn get_session(state: &Arc<State>, args: &HandlerArgs<'_>) -> Option<Arc<Session>> {
    let session_id = get_cookie(&args.head.headers, COOKIE_SESSION)?;
    let session = state.sessions.get(&session_id).await?;
    let still_valid = match state.get_user(&session.user_id).await {
        Ok(Some(u)) => constant_time_eq(u.password.as_bytes(), session.password.as_bytes()),
        Ok(None) => false,
        Err(e) => {
            state.log.log_err(loga::DEBUG, e.context_with("Session user lookup failed", ea!(user = session.user_id)));
            false
        },
    };
    if !still_valid {
        state.log.log_with(loga::INFO, "Invalidating session: user removed or password changed", ea!(user = session.user_id));
        state.sessions.remove(&session_id).await;
        return None;
    }
    return Some(session);
}

pub async fn handle_authorize<'a>(state: &'a Arc<State>, args: HandlerArgs<'a>) -> Response<Body> {
    let client_ip = client_ip(state, &args);
    let bad_request = |title: &str, message: &str| {
        state.log.log_with(loga::WARN, "Rejecting authorize request", ea!(client_ip = client_ip, reason = message));
        return show_message(state, StatusCode::BAD_REQUEST, title, message);
    };

    #[derive(Serialize, Deserialize)]
    struct OidcParams {
        client_id: String,
        redirect_uri: String,
        response_type: String,
        scope: String,
        state: Option<String>,
        nonce: Option<Nonce>,
        code_challenge: Option<String>,
        code_challenge_method: Option<String>,
    }

    let oidc_params = match serde_urlencoded::from_str::<OidcParams>(&args.query) {
        Ok(p) => p,
        Err(e) => {
            return bad_request("Invalid request", &format!("Invalid OIDC parameters in request: {}", e));
        },
    };

    // The client and redirect URI must be validated before anything is sent to the
    // redirect URI.
    let client = match state.get_client(&oidc_params.client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return bad_request("Invalid request", &format!("Unknown client_id [{}]", oidc_params.client_id));
        },
        Err(e) => {
            state.log.log_err(loga::WARN, e.context_with("Client lookup failed", ea!(client_id = oidc_params.client_id)));
            return bad_request("Invalid request", &format!("Unknown client_id [{}]", oidc_params.client_id));
        },
    };
    if oidc_params.redirect_uri.contains('#') || !client.redirect_uris.iter().any(|u| u == &oidc_params.redirect_uri) {
        return bad_request(
            "Invalid request",
            &format!("The redirect_uri [{}] is not registered for this client", oidc_params.redirect_uri),
        );
    }

    // From here on, errors go back to the client via the (validated) redirect URI
    #[derive(Serialize)]
    struct OidcErrorParams<'a> {
        error: &'a str,
        error_description: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        state: &'a Option<String>,
    }

    let redirect_error = |error: &str, description: &str| {
        state.log.log_with(loga::WARN, "Rejecting authorize request", ea!(client_ip = client_ip, reason = description));
        return redirect(append_query(&oidc_params.redirect_uri, &OidcErrorParams {
            error: error,
            error_description: description,
            state: &oidc_params.state,
        }), vec![]);
    };
    if oidc_params.response_type != "code" {
        return redirect_error(
            "unsupported_response_type",
            &format!("Unsupported response_type [{}]; only [code] is supported", oidc_params.response_type),
        );
    }
    if !oidc_params.scope.split_ascii_whitespace().any(|s| s == "openid") {
        return redirect_error("invalid_scope", &format!("Scope [{}] must include [openid]", oidc_params.scope));
    }
    let pkce = match (&oidc_params.code_challenge, oidc_params.code_challenge_method.as_deref()) {
        (Some(c), Some("S256")) => Some(c.clone()),
        (Some(_), _) => {
            return redirect_error("invalid_request", "Only the S256 code_challenge_method is supported");
        },
        (None, _) => {
            if client.secret.is_none() {
                return redirect_error("invalid_request", "PKCE (code_challenge) is required for public clients");
            }
            None
        },
    };

    #[derive(Serialize)]
    struct OidcReturnParams<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        state: &'a Option<String>,
        code: &'a str,
    }

    let issue_code = |session: Arc<Session>, cookies: Vec<String>| {
        let state = state.clone();
        let oidc_params = &oidc_params;
        let pkce = pkce.clone();
        async move {
            let authorization_code = random_token();
            state.authorization_codes.insert(authorization_code.clone(), Arc::new(AuthorizationCodeData {
                nonce: oidc_params.nonce.clone(),
                client_id: oidc_params.client_id.clone(),
                redirect_uri: oidc_params.redirect_uri.clone(),
                pkce: pkce,
                session: session,
            })).await;
            return redirect(append_query(&oidc_params.redirect_uri, &OidcReturnParams {
                state: &oidc_params.state,
                code: &authorization_code,
            }), cookies);
        }
    };

    // Already identified (cookie), return early
    if let Some(session) = get_session(state, &args).await {
        return issue_code(session, vec![]).await;
    }

    // Handle login form response
    let mut error = false;
    shed!{
        if args.head.method != Method::POST {
            break;
        }
        let body = match read_body(args.body).await {
            Ok(b) => b,
            Err(e) => {
                state.log.log_err(loga::WARN, e.context_with("Error reading login form body", ea!(client_ip = client_ip)));
                error = true;
                break;
            },
        };
        match check_login(state, &args.head.headers, body, client_ip).await {
            Ok(r) => match r {
                CheckLoginRes::Resp(r) => {
                    return r;
                },
                CheckLoginRes::Fail => {
                    error = true;
                },
                CheckLoginRes::Pass(res) => {
                    let session_id = random_token();
                    let session = Arc::new(Session {
                        user_id: res.user,
                        password: res.password,
                    });
                    state.sessions.insert(session_id.clone(), session.clone()).await;
                    return issue_code(
                        session,
                        vec![build_cookie(state, COOKIE_SESSION, &session_id, SESSION_IDLE)],
                    ).await;
                },
            },
            Err(e) => {
                state.log.log_err(loga::WARN, e.context("Unexpected error validating user"));
                error = true;
            },
        }
    }
    return show_login(state, args.query, error).await;
}

pub async fn handle_token<'a>(state: &'a Arc<State>, args: HandlerArgs<'a>) -> Response<Body> {
    let client_ip = client_ip(state, &args);

    fn resp_err(status: StatusCode, error: &str, description: &str) -> Response<Body> {
        let mut resp =
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .header(CACHE_CONTROL, "no-store")
                .header(PRAGMA, "no-cache");
        if status == StatusCode::UNAUTHORIZED {
            resp = resp.header(WWW_AUTHENTICATE, "Basic realm=\"fdap-login\"");
        }
        return resp.body(body_full(serde_json::to_vec(&json!({
            "error": error,
            "error_description": description,
        })).unwrap())).unwrap();
    }

    let reject = |status: StatusCode, error: &str, description: &str| {
        state.log.log_with(loga::WARN, "Rejecting token request", ea!(client_ip = client_ip, reason = description));
        return resp_err(status, error, description);
    };
    if args.head.method != Method::POST {
        return reject(StatusCode::BAD_REQUEST, "invalid_request", "Token requests must be POST");
    }
    let body = match read_body(args.body).await {
        Ok(b) => b,
        Err(e) => {
            return reject(StatusCode::BAD_REQUEST, "invalid_request", &e.to_string());
        },
    };

    #[derive(Deserialize)]
    struct OidcParams {
        grant_type: Option<String>,
        code: Option<String>,
        redirect_uri: Option<String>,
        client_id: Option<String>,
        client_secret: Option<String>,
        code_verifier: Option<String>,
    }

    let Ok(oidc_params) = serde_urlencoded::from_bytes::<OidcParams>(&body) else {
        return reject(StatusCode::BAD_REQUEST, "invalid_request", "Couldn't parse form body");
    };

    // Client credentials: HTTP basic auth (client_secret_basic) or form body
    // (client_secret_post / none).
    let mut client_id = oidc_params.client_id;
    let mut client_secret = oidc_params.client_secret;
    if let Some(auth) = args.head.headers.get(AUTHORIZATION) {
        let parsed = shed!{
            'parsed _;
            let Ok(auth) = auth.to_str() else {
                break 'parsed None;
            };
            let Some(b64) = auth.strip_prefix("Basic ") else {
                break 'parsed None;
            };
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                break 'parsed None;
            };
            let Ok(decoded) = String::from_utf8(decoded) else {
                break 'parsed None;
            };
            let Some((id, secret)) = decoded.split_once(':') else {
                break 'parsed None;
            };
            let decode = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8().map(|x| x.to_string());
            let (Ok(id), Ok(secret)) = (decode(id), decode(secret)) else {
                break 'parsed None;
            };
            break 'parsed Some((id, secret));
        };
        let Some((id, secret)) = parsed else {
            return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Malformed Authorization header");
        };
        if client_id.as_ref().is_some_and(|c| c != &id) || client_secret.is_some() {
            return reject(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Client credentials provided both via Authorization header and body, and they differ",
            );
        }
        client_id = Some(id);
        client_secret = Some(secret);
    }
    let Some(client_id) = client_id else {
        return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Missing client_id");
    };
    let client = match state.get_client(&client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client");
        },
        Err(e) => {
            state.log.log_err(loga::WARN, e.context_with("Client lookup failed", ea!(client_id = client_id)));
            return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client");
        },
    };
    match (&client.secret, &client_secret) {
        (Some(want), Some(got)) => {
            if !constant_time_eq(want.as_bytes(), got.as_bytes()) {
                return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Bad client secret");
            }
        },
        (Some(_), None) => {
            return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Client secret required");
        },
        (None, Some(_)) => {
            return reject(StatusCode::UNAUTHORIZED, "invalid_client", "Client is public and has no secret");
        },
        (None, None) => {
            // Public client, authenticated by PKCE below
        },
    }

    // Grant
    if oidc_params.grant_type.as_deref() != Some("authorization_code") {
        return reject(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only the authorization_code grant type is supported",
        );
    }
    let Some(code) = oidc_params.code else {
        return reject(StatusCode::BAD_REQUEST, "invalid_request", "Missing code");
    };
    // Single use: remove atomically
    let Some(code_data) = state.authorization_codes.remove(&code).await else {
        return reject(StatusCode::BAD_REQUEST, "invalid_grant", "Unknown or expired code");
    };
    if code_data.client_id != client_id {
        return reject(StatusCode::BAD_REQUEST, "invalid_grant", "Code was issued to a different client");
    }
    if let Some(redirect_uri) = &oidc_params.redirect_uri {
        if redirect_uri != &code_data.redirect_uri {
            return reject(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "redirect_uri doesn't match the authorization request",
            );
        }
    }
    match (&code_data.pkce, &oidc_params.code_verifier) {
        (Some(challenge), Some(verifier)) => {
            let got = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone()));
            if !constant_time_eq(got.as_str().as_bytes(), challenge.as_bytes()) {
                return reject(StatusCode::BAD_REQUEST, "invalid_grant", "code_verifier doesn't match code_challenge");
            }
        },
        (Some(_), None) => {
            return reject(StatusCode::BAD_REQUEST, "invalid_grant", "Missing code_verifier");
        },
        (None, Some(_)) => {
            return reject(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "code_verifier provided but authorization request had no code_challenge",
            );
        },
        (None, None) => { },
    }

    #[derive(Serialize)]
    struct OidcReturnParams<'a> {
        access_token: &'a str,
        token_type: &'a str,
        expires_in: u32,
        id_token: CoreIdToken,
    }

    let now = Utc::now();
    let id_token =
        match CoreIdToken::new(
            IdTokenClaims::new(
                IssuerUrl::new(state.public_base_url.clone()).unwrap(),
                vec![Audience::new(code_data.client_id.clone())],
                now + chrono::Duration::hours(1),
                now,
                StandardClaims::new(SubjectIdentifier::new(code_data.session.user_id.clone())),
                EmptyAdditionalClaims {},
            ).set_nonce(code_data.nonce.clone()),
            &state.jwt_key,
            JWS_SIGNING_ALG,
            None,
            None,
        ) {
            Ok(t) => t,
            Err(e) => {
                state.log.log_err(loga::WARN, loga::err(format!("Error signing id token: {}", e)));
                return resp_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "Error signing token");
            },
        };
    let mut resp = response_200_json(OidcReturnParams {
        // There's no resource server (no userinfo endpoint), so this is an opaque
        // placeholder - the id_token carries everything.
        access_token: &random_token(),
        token_type: "Bearer",
        expires_in: 3600,
        id_token: id_token,
    });
    resp.headers_mut().insert(CACHE_CONTROL, "no-store".parse().unwrap());
    resp.headers_mut().insert(PRAGMA, "no-cache".parse().unwrap());
    return resp;
}

pub async fn handle_logout<'a>(state: &'a Arc<State>, args: HandlerArgs<'a>) -> Response<Body> {
    if let Some(session_id) = get_cookie(&args.head.headers, COOKIE_SESSION) {
        if let Some(session) = state.sessions.remove(&session_id).await {
            state.log.log_with(loga::INFO, "Logged out", ea!(user = session.user_id));
        }
    }
    let mut resp = show_message(state, StatusCode::OK, "Logged out", "You have been logged out.");
    resp
        .headers_mut()
        .insert(
            SET_COOKIE,
            build_cookie(state, COOKIE_SESSION, "", std::time::Duration::ZERO).parse().unwrap(),
        );
    return resp;
}

pub fn endpoints(state: &Arc<State>) -> BTreeMap<String, Box<dyn Handler<Body>>> {
    let url = |path: &str| format!("{}/{}", state.public_base_url, path);
    let well_known = json!({
        "issuer": state.public_base_url,
        "authorization_endpoint": url(PATH_AUTHORIZE),
        "token_endpoint": url(PATH_TOKEN),
        "jwks_uri": url(PATH_JWKS),
        "end_session_endpoint": url(PATH_LOGOUT),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "scopes_supported": ["openid"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce"],
    });
    let jwks = json!({
        "keys": [state.jwt_key.as_verification_key()],
    });
    return [
        //. .
        ("/.well-known/openid-configuration".to_string(), {
            Box::new(handler!((well_known: serde_json::Value)(_args -> Body) {
                return response_200_json(well_known);
            })) as Box<dyn Handler<Body>>
        }),
        (format!("/{}", PATH_JWKS), {
            Box::new(handler!((jwks: serde_json::Value)(_args -> Body) {
                return response_200_json(jwks);
            })) as Box<dyn Handler<Body>>
        }),
        (format!("/{}", PATH_AUTHORIZE), {
            Box::new(handler!((state: Arc < State >)(args -> Body) {
                return handle_authorize(state, args).await;
            })) as Box<dyn Handler<Body>>
        }),
        (format!("/{}", PATH_TOKEN), {
            Box::new(handler!((state: Arc < State >)(args -> Body) {
                return handle_token(state, args).await;
            })) as Box<dyn Handler<Body>>
        }),
        (format!("/{}", PATH_LOGOUT), {
            Box::new(handler!((state: Arc < State >)(args -> Body) {
                return handle_logout(state, args).await;
            })) as Box<dyn Handler<Body>>
        }),
    ].into_iter().collect();
}
