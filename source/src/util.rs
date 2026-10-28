use {
    crate::state::State,
    htwrap::htserve::handler::HandlerArgs,
    std::net::IpAddr,
};

/// Determine the originating client IP. `Forwarded`/`X-Forwarded-For` headers are
/// only honored when the direct peer is a trusted proxy, and only hops added by
/// trusted proxies are skipped.
pub fn client_ip(state: &State, args: &HandlerArgs) -> IpAddr {
    let peer = args.peer_addr.ip();
    let is_trusted = |ip: &IpAddr| state.trusted_proxies.iter().any(|n| n.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let Ok(forwarded) = htwrap::htserve::forwarded::parse_all_forwarded(&args.head.headers) else {
        return peer;
    };
    // Hops are ordered first = closest to the client. Walk from our end and stop at the
    // first address that isn't one of our proxies.
    for hop in forwarded.iter().rev() {
        let Some(ip) = hop.for_.as_ref().and_then(|n| n.ip()) else {
            // Unknown/obfuscated node; can't go further back reliably
            return peer;
        };
        if !is_trusted(&ip) {
            return ip;
        }
    }
    return peer;
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    if a.len() != b.len() {
        return false;
    }
    return a.ct_eq(b).into();
}

pub fn random_token() -> String {
    use rand::distr::SampleString;

    return rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 48);
}
