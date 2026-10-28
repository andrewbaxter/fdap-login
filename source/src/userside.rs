use {
    crate::{
        state::{
            State,
            CSRF_TTL,
        },
        util::{
            constant_time_eq,
            random_token,
        },
    },
    argon2::{
        PasswordHash,
        PasswordVerifier,
    },
    askama::DynTemplate,
    cookie::{
        Cookie,
        CookieBuilder,
        SameSite,
    },
    http::{
        header::{
            CACHE_CONTROL,
            CONTENT_TYPE,
            COOKIE,
            SET_COOKIE,
        },
        HeaderMap,
        Response,
        StatusCode,
    },
    htwrap::htserve::responses::{
        body_full,
        response_429,
        Body,
    },
    hyper::body::Bytes,
    loga::ea,
    serde::Deserialize,
    std::{
        net::IpAddr,
        sync::Arc,
    },
};

pub const COOKIE_SESSION: &str = "fdap_login_session";
pub const COOKIE_CSRF: &str = "fdap_login_csrf";

pub fn build_cookie<'a>(state: &State, name: &'a str, value: &'a str, max_age: std::time::Duration) -> String {
    return CookieBuilder::new(name, value)
        .http_only(true)
        .secure(state.public_base_url.starts_with("https://"))
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(cookie::time::Duration::seconds(max_age.as_secs() as i64))
        .build()
        .to_string();
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all(COOKIE) {
        let Ok(v) = v.to_str() else {
            continue;
        };
        for c in Cookie::split_parse(v) {
            let Ok(c) = c else {
                continue;
            };
            if c.name() == name {
                return Some(c.value().to_string());
            }
        }
    }
    return None;
}

/// Render the login form, issuing a fresh CSRF token (cookie + hidden form field).
pub async fn show_login(state: &Arc<State>, query: &str, error: bool) -> Response<Body> {
    #[derive(askama::Template)]
    #[template(path = "auth_form.html")]
    struct AuthFormParams<'a> {
        error: bool,
        oidc_params: &'a str,
        base_url: &'a str,
        csrf: &'a str,
    }

    let csrf = random_token();
    state.csrf_tokens.insert(csrf.clone(), ()).await;
    return http::Response::builder()
        .status(http::StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header(SET_COOKIE, build_cookie(state, COOKIE_CSRF, &csrf, CSRF_TTL))
        .body(body_full(AuthFormParams {
            error: error,
            oidc_params: query,
            base_url: &state.public_base_url,
            csrf: &csrf,
        }.dyn_render().unwrap().into_bytes()))
        .unwrap();
}

/// Render a simple message page (errors that can't be returned to the client, logout
/// confirmation).
pub fn show_message(state: &State, status: StatusCode, title: &str, message: &str) -> Response<Body> {
    #[derive(askama::Template)]
    #[template(path = "message.html")]
    struct MessageParams<'a> {
        title: &'a str,
        message: &'a str,
        base_url: &'a str,
    }

    return http::Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(body_full(MessageParams {
            title: title,
            message: message,
            base_url: &state.public_base_url,
        }.dyn_render().unwrap().into_bytes()))
        .unwrap();
}

pub struct CheckLoginResPass {
    pub user: String,
    /// Password hash at time of login
    pub password: String,
}

pub enum CheckLoginRes {
    Resp(Response<Body>),
    Pass(CheckLoginResPass),
    Fail,
}

async fn verify_password(password: String, hash: String) -> Result<bool, loga::Error> {
    // Hashing is CPU heavy (by design); keep it off the async threads.
    return Ok(tokio::task::spawn_blocking(move || {
        let Ok(hash) = PasswordHash::new(&hash) else {
            return false;
        };
        let verifiers: [&dyn PasswordVerifier<PasswordHash>; 2] =
            [&argon2::Argon2::default(), &scrypt::Scrypt::default()];
        return verifiers.iter().any(|v| v.verify_password(password.as_bytes(), &hash).is_ok());
    }).await.map_err(|e| loga::err(e.to_string()))?);
}

pub async fn check_login(
    state: &Arc<State>,
    headers: &HeaderMap,
    body: Bytes,
    client_ip: IpAddr,
) -> Result<CheckLoginRes, loga::Error> {
    // Rate limit before doing anything that costs us or reveals anything
    if state.authorize_ratelimit.check_key(&client_ip).is_err() {
        state.log.log_with(loga::WARN, "Login rate limit exceeded", ea!(client_ip = client_ip));
        return Ok(CheckLoginRes::Resp(response_429()));
    };

    #[derive(Deserialize)]
    struct FormResp {
        user: String,
        password: String,
        csrf: String,
    }

    // Deliberately not including the body in the error: it may contain a password.
    let Ok(resp) = serde_urlencoded::from_bytes::<FormResp>(&body) else {
        state.log.log_with(loga::WARN, "Login form response couldn't be parsed", ea!(client_ip = client_ip));
        return Ok(CheckLoginRes::Fail);
    };

    // CSRF: the token must have been issued by us (and not used yet), and the browser
    // must present the matching cookie.
    let csrf_ok = match get_cookie(headers, COOKIE_CSRF) {
        Some(cookie) => {
            constant_time_eq(cookie.as_bytes(), resp.csrf.as_bytes()) &&
                state.csrf_tokens.remove(&resp.csrf).await.is_some()
        },
        None => false,
    };
    if !csrf_ok {
        state.log.log_with(loga::WARN, "Login form response has missing or invalid CSRF token", ea!(client_ip = client_ip));
        return Ok(CheckLoginRes::Fail);
    }

    // Look up user. If not found, verify against a dummy hash anyway so the response
    // time doesn't reveal whether the user exists.
    let user = match state.get_user(&resp.user).await {
        Ok(Some(u)) => Some(u),
        Ok(None) => None,
        Err(e) => {
            state.log.log_err(loga::DEBUG, e.context_with("User lookup failed", ea!(user = resp.user)));
            None
        },
    };
    let Some(user) = user else {
        verify_password(resp.password, state.dummy_password.clone()).await?;
        state.log.log_with(loga::WARN, "Login failed: no such user", ea!(client_ip = client_ip, user = resp.user));
        return Ok(CheckLoginRes::Fail);
    };
    if !verify_password(resp.password, user.password.clone()).await? {
        state.log.log_with(loga::WARN, "Login failed: bad password", ea!(client_ip = client_ip, user = resp.user));
        return Ok(CheckLoginRes::Fail);
    }
    state.log.log_with(loga::INFO, "Login succeeded", ea!(client_ip = client_ip, user = resp.user));
    return Ok(CheckLoginRes::Pass(CheckLoginResPass {
        user: resp.user,
        password: user.password,
    }));
}
