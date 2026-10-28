use {
    aargvark::{
        traits_impls::AargvarkJson,
        vark,
        Aargvark,
    },
    argon2::{
        Argon2,
        PasswordHasher,
    },
    ed25519_dalek::pkcs8::EncodePrivateKey,
    fdap_login::{
        interface::config::Config,
        oidc,
        state::{
            State,
            AUTHORIZATION_CODE_TTL,
            CSRF_TTL,
            SESSION_IDLE,
        },
        static_,
    },
    governor::Quota,
    http::Uri,
    htwrap::htserve::{
        self,
        handler::PathRouter,
    },
    loga::{
        ea,
        fatal,
        ErrContext,
        Log,
        ResultContext,
    },
    moka::future::Cache,
    openidconnect::core::CoreEdDsaPrivateSigningKey,
    path_absolutize::Absolutize,
    std::{
        collections::HashMap,
        path::Path,
        sync::Arc,
        time::Duration,
    },
    taskmanager::TaskManager,
    tokio::net::TcpListener,
    tokio_stream::wrappers::TcpListenerStream,
};

#[derive(Aargvark)]
struct RunArgs {
    config: AargvarkJson<Config>,
    /// Check the config and exit
    validate: Option<()>,
}

#[derive(Aargvark)]
enum Command {
    /// Interactively hash a password for storing in FDAP
    HashPassword,
    /// Generate a random secret suitable for `fdap_token` or a client secret
    GenerateSecret,
    Run(RunArgs),
}

#[derive(Aargvark)]
struct Args {
    command: Command,
}

fn generate_key_pem() -> String {
    return ed25519_dalek::SigningKey::generate(&mut rand::rng())
        .to_pkcs8_pem(pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();
}

fn load_or_create_key(path: &Path) -> Result<String, loga::Error> {
    match std::fs::read_to_string(path) {
        Ok(pem) => return Ok(pem),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => { },
        Err(e) => return Err(e.context_with("Error reading JWT key file", ea!(path = path.to_string_lossy()))),
    }
    let pem = generate_key_pem();
    {
        use std::io::Write;

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            opts.mode(0o600);
        }
        let mut f = opts.open(path).context_with("Error creating JWT key file", ea!(path = path.to_string_lossy()))?;
        f.write_all(pem.as_bytes()).context_with("Error writing JWT key file", ea!(path = path.to_string_lossy()))?;
    }
    return Ok(pem);
}

async fn main1() -> Result<(), loga::Error> {
    let args = vark::<Args>();
    match args.command {
        Command::HashPassword => {
            let pw = rpassword::prompt_password("Enter your password: ")?;
            let pw2 = rpassword::prompt_password("Confirm your password: ")?;
            if pw != pw2 {
                return Err(loga::err("Passwords don't match"));
            }
            println!(
                "{}",
                Argon2::default()
                    .hash_password(pw.as_bytes())
                    .context("Error hashing password")?
            );
        },
        Command::GenerateSecret => {
            println!("{}", fdap_login::util::random_token());
        },
        Command::Run(args) => {
            let config = args.config.value;
            let log = Log::new_root(if config.debug {
                loga::DEBUG
            } else {
                loga::INFO
            });

            // Normalize/validate config
            let public_base_url = {
                let s = config.public_base_url.0.to_string();
                let s = s.trim_end_matches('/').to_string();
                let u = Uri::try_from(s.as_str()).context("Invalid public_base_url")?;
                if u.scheme().is_none() || u.host().is_none() {
                    return Err(loga::err("public_base_url must be absolute, with scheme and host"));
                }
                if u.query().is_some() {
                    return Err(loga::err("public_base_url must not have a query string"));
                }
                s
            };
            let static_dir = match config.static_dir {
                Some(d) => Some(
                    d
                        .absolutize()
                        .context_with("Invalid static_dir", ea!(path = d.to_string_lossy()))?
                        .to_path_buf(),
                ),
                None => None,
            };
            let login_attempts_per_minute =
                config
                    .login_attempts_per_minute
                    .try_into()
                    .ok()
                    .context("login_attempts_per_minute must be greater than zero")?;
            let jwt_key_pem = match &config.jwt_key_path {
                Some(p) => load_or_create_key(p)?,
                None => {
                    log.log(
                        loga::WARN,
                        "No jwt_key_path configured; generating ephemeral signing key. Tokens will be invalidated on restart.",
                    );
                    generate_key_pem()
                },
            };
            let jwt_key =
                CoreEdDsaPrivateSigningKey::from_ed25519_pem(&jwt_key_pem, None)
                    .map_err(|e| loga::err(format!("Error loading JWT key: {}", e)))?;
            if args.validate.is_some() {
                return Ok(());
            }

            let tm = TaskManager::new();
            let state = Arc::new(State {
                log: log.clone(),
                public_base_url: public_base_url,
                fdap: fdap::Client::builder()
                    .with_base_url(config.fdap_base_url.0)
                    .with_token(config.fdap_token)
                    .with_log(log.clone())
                    .build()?,
                trusted_proxies: config.trusted_proxies,
                sessions: Cache::builder().max_capacity(100_000).time_to_idle(SESSION_IDLE).build(),
                authorization_codes: Cache::builder()
                    .max_capacity(100_000)
                    .time_to_live(AUTHORIZATION_CODE_TTL)
                    .build(),
                csrf_tokens: Cache::builder().max_capacity(100_000).time_to_live(CSRF_TTL).build(),
                authorize_ratelimit: governor::RateLimiter::keyed(Quota::per_minute(login_attempts_per_minute)),
                jwt_key: jwt_key,
                static_dir: static_dir,
                dummy_password: Argon2::default()
                    .hash_password(fdap_login::util::random_token().as_bytes())
                    .context("Error generating dummy password hash")?
                    .to_string(),
            });

            // The keyed rate limiter accumulates state for every key it sees; drop stale
            // ones periodically.
            tm.periodic("Rate limiter cleanup", Duration::from_secs(60), {
                let state = state.clone();
                move || {
                    let state = state.clone();
                    async move {
                        state.authorize_ratelimit.retain_recent();
                    }
                }
            });
            tm.critical_stream(
                format!("Http server - {}", config.bind_addr),
                TcpListenerStream::new(
                    TcpListener::bind(&config.bind_addr).await.stack_context(&log, "Error binding to address")?,
                ),
                {
                    let log = log.clone();
                    let state = state.clone();
                    let mut routes = HashMap::new();
                    routes.insert("/static".to_string(), static_::endpoint(&state));
                    for (k, v) in oidc::endpoints(&state) {
                        routes.insert(k, v);
                    }
                    let routes =
                        Arc::new(
                            PathRouter::new(
                                routes,
                            ).map_err(
                                |e| loga::agg_err("Invalid paths in router", e.into_iter().map(loga::err).collect()),
                            )?,
                        );
                    move |stream| {
                        let log = log.clone();
                        let routes = routes.clone();
                        async move {
                            let stream = match stream {
                                Ok(s) => s,
                                Err(e) => {
                                    log.log_err(loga::DEBUG, e.context("Error opening peer stream"));
                                    return Ok(());
                                },
                            };
                            htserve::handler::root_handle_http(
                                &log,
                                htserve::handler::Limits::default(),
                                routes,
                                stream,
                            );
                            return Ok(());
                        }
                    }
                },
            );
            tm.join(&log).await?;
        },
    }
    return Ok(());
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    match main1().await {
        Ok(_) => (),
        Err(e) => {
            fatal(e);
        },
    }
}
