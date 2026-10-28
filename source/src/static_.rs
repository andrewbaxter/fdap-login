use {
    crate::state::State,
    flowcontrol::ta_return,
    http::{
        header::{
            ETAG,
            IF_NONE_MATCH,
        },
        HeaderMap,
        Response,
    },
    htwrap::{
        handler,
        htserve::{
            self,
            handler::Handler,
            responses::{
                body_full,
                response_404,
                response_503,
                Body,
            },
        },
    },
    path_absolutize::Absolutize,
    std::{
        hash::{
            DefaultHasher,
            Hash,
            Hasher,
        },
        sync::Arc,
    },
};

/// Check an `If-None-Match` header value (possibly a list, possibly weak
/// validators) against an etag.
fn etag_matches(header: &[u8], etag: &str) -> bool {
    let Ok(header) = std::str::from_utf8(header) else {
        return false;
    };
    let etag = etag.strip_prefix("W/").unwrap_or(etag);
    for candidate in header.split(',') {
        let candidate = candidate.trim();
        if candidate == "*" {
            return true;
        }
        if candidate.strip_prefix("W/").unwrap_or(candidate) == etag {
            return true;
        }
    }
    return false;
}

pub fn endpoint(state: &Arc<State>) -> Box<dyn Handler<Body>> {
    return Box::new(handler!((state: Arc < State >)(args -> Body) {
        let Some(static_dir) = &state.static_dir else {
            return response_404();
        };
        match async {
            ta_return!(Response < Body >, loga::Error);
            let subpath = args.subpath.strip_prefix("/").unwrap_or(&args.subpath);
            let Ok(path) = static_dir.join(subpath).absolutize().map(|x| x.to_path_buf()) else {
                return Ok(response_404());
            };
            if !path.starts_with(static_dir) {
                return Ok(response_404());
            }
            let meta = match tokio::fs::metadata(&path).await {
                Ok(m) => m,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                        return Ok(response_404());
                    },
                    _ => {
                        return Err(e.into());
                    },
                },
            };
            if !meta.is_file() {
                return Ok(response_404());
            }
            // Etag from size + mtime, so it changes when the file is replaced.
            let etag = {
                let mut h = DefaultHasher::new();
                meta.len().hash(&mut h);
                if let Ok(m) = meta.modified() {
                    if let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) {
                        d.as_nanos().hash(&mut h);
                    }
                }
                format!("\"{:x}\"", h.finish())
            };
            if let Some(h) = args.head.headers.get(IF_NONE_MATCH) {
                if etag_matches(h.as_bytes(), &etag) {
                    return Ok(
                        Response::builder()
                            .status(304)
                            .header(ETAG, etag.as_str())
                            .body(body_full(vec![]))
                            .unwrap(),
                    );
                }
            }
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            return Ok(htserve::responses::response_file(&args.head.headers, &mime.to_string(), &path, false, &{
                let mut m = HeaderMap::with_capacity(1);
                m.insert(ETAG, http::HeaderValue::from_str(&etag).unwrap());
                m
            }).await?);
        }.await {
            Ok(r) => r,
            Err(e) => {
                state.log.log_err(loga::WARN, e.context("Error serving static response"));
                return response_503();
            },
        }
    }));
}
