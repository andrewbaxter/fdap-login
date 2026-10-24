use {
    http::{
        request::Parts,
        uri::PathAndQuery,
        Uri,
    },
    htwrap::htserve::{
        self,
        forwarded::get_original_base_url,
    },
    loga::{
        ea,
        ResultContext,
    },
};

pub fn get_base_url(full_url: &Uri, head: &Parts) -> Result<Uri, loga::Error> {
    let forwarded = htserve::forwarded::parse_all_forwarded(&head.headers).unwrap_or_default();
    if !forwarded.is_empty() {
        return Ok(get_original_base_url(full_url, &forwarded)?);
    }
    let mut parts = full_url.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::from_static("/"));
    let out = Uri::from_parts(parts).context_with("Error building base url from request url", ea!(url = full_url))?;
    match out.host() {
        Some(h) if !h.is_empty() => { },
        _ => {
            return Err(
                loga::err_with(
                    "Request doesn't contain enough information to construct absolute base url",
                    ea!(url = out),
                ),
            );
        },
    }
    return Ok(out);
}
