//! The return link of a request: the address the app offers to open after the user has answered.
//!
//! The registry stores it and shows it in `request_info`; nothing else depends on it. It is not in the binding, so
//! a proof does not commit to it, and the app must not follow it before a verified answer (docs/design/protocol.md,
//! section 3). What the app can safely show is the host, so the rules here leave no room for two readers to see
//! different hosts in one link:
//!
//! - `https://` in lower case, at most 512 bytes, only printable ASCII (no spaces or control characters, no
//!   look-alike letters: a host written in another script is given in punycode, `xn--...`);
//! - no user name or password, which would put a different name before the real host;
//! - no backslash, which some readers take for a slash, and no fragment (`#...`), which never reaches a server and
//!   so cannot name where the service wants the user (the rule can be relaxed later, not tightened);
//! - a host of DNS labels (letters, digits and hyphens, dot-separated) and an optional port, **not an IP address**: a
//!   browser reads a host whose last label is a number as an IPv4 address (`https://2130706433/`, `https://0x7f.1/` and
//!   `https://1.1/` open 127.0.0.1 and 1.0.0.1), so such a host is refused, however it is written.
use crate::types::ApiResult;

pub const MAX_BYTES: usize = 512;
const MAX_HOST_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// Ok if `url` may be stored as a return link, or what is wrong with it.
pub fn check(url: &str) -> ApiResult<()> {
    if url.len() > MAX_BYTES {
        return Err(format!("return_url is {} bytes; at most {MAX_BYTES}", url.len()));
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("return_url must be printable ASCII without spaces (percent-encode other characters, give a host in punycode)".into());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("return_url must start with https://".into());
    };
    if url.contains('\\') {
        return Err("return_url must not contain a backslash".into());
    }
    if url.contains('#') {
        return Err("return_url must not have a fragment (#...)".into());
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("return_url must not have a user name or password".into());
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    check_host(host)?;
    port.map_or(Ok(()), check_port)
}

fn check_host(host: &str) -> ApiResult<()> {
    if host.is_empty() {
        return Err("return_url has no host".into());
    }
    let label_ok = |label: &str| {
        (1..=MAX_LABEL_BYTES).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if host.len() > MAX_HOST_BYTES || !host.split('.').all(label_ok) {
        return Err(format!(
            "the host of return_url, {host:?}, must be a DNS name: labels of letters, digits and hyphens, separated by dots"
        ));
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|b| b.is_ascii_digit()) || last[..2.min(last.len())].eq_ignore_ascii_case("0x") {
        return Err(format!("the host of return_url, {host:?}, must be a name, not an IP address (a browser reads a host whose last label is a number as one)"));
    }
    Ok(())
}

fn check_port(port: &str) -> ApiResult<()> {
    match port.parse::<u16>() {
        Ok(1..) if port.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
        _ => Err(format!("the port of return_url, {port:?}, must be a number from 1 to 65535")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_to_a_service_are_accepted() {
        for url in [
            "https://example.com",
            "https://example.com/",
            "https://example.com/done?request=7&state=a%20b",
            "https://app.example.co.uk:8443/path/to/page",
            "https://xn--bcher-kva.example/",
            "https://a-b.example.com?x=1",
            "https://1.example.com/ok",
            "https://localhost/ok",
            "https://example.com/path@not-the-host",
        ] {
            assert_eq!(check(url), Ok(()), "{url}");
        }
    }

    #[test]
    fn what_could_show_the_user_another_host_is_refused() {
        for (url, reason) in [
            ("http://example.com/", "must start with https://"),
            ("HTTPS://example.com/", "must start with https://"),
            ("ipp://request?c=x&r=1", "must start with https://"),
            ("javascript:alert(1)", "must start with https://"),
            ("//example.com/", "must start with https://"),
            ("example.com", "must start with https://"),
            ("", "must start with https://"),
            ("https://", "has no host"),
            ("https:///path", "has no host"),
            ("https://?x=1", "has no host"),
            ("https://user@example.com/", "user name or password"),
            ("https://user:secret@example.com/", "user name or password"),
            ("https://example.com@evil.example/", "user name or password"),
            ("https://evil.example\\@example.com/", "backslash"),
            ("https://example.com/#done", "fragment"),
            ("https://example.com/path#", "fragment"),
            ("https://exa mple.com/", "printable ASCII"),
            ("https://example.com/\n", "printable ASCII"),
            ("https://example.com/\u{7f}", "printable ASCII"),
            ("https://b\u{fc}cher.example/", "printable ASCII"),
            ("https://\u{430}pple.example/", "printable ASCII"),
            ("https://[::1]/", "must be a DNS name"),
            ("https://127.0.0.1/", "not an IP address"),
            ("https://203.0.113.7:8443/", "not an IP address"),
            ("https://2130706433/", "not an IP address"),
            ("https://0x7f.1/", "not an IP address"),
            ("https://0X7F000001/", "not an IP address"),
            ("https://1.1/", "not an IP address"),
            ("https://example.123/", "not an IP address"),
            ("https://example.0xyz/", "not an IP address"),
            ("https://example..com/", "must be a DNS name"),
            ("https://example.com./", "must be a DNS name"),
            ("https://.example.com/", "must be a DNS name"),
            ("https://-example.com/", "must be a DNS name"),
            ("https://exa_mple.com/", "must be a DNS name"),
            ("https://example.com:/", "port"),
            ("https://example.com:0/", "port"),
            ("https://example.com:65536/", "port"),
            ("https://example.com:80a/", "port"),
            ("https://example.com:+80/", "port"),
            ("https://example.com:1:2/", "port"),
        ] {
            let error = check(url).expect_err(url);
            assert!(error.contains(reason), "{url:?}: {error}");
        }
    }

    #[test]
    fn the_length_limit_is_512_bytes() {
        let base = "https://example.com/";
        let at_limit = format!("{base}{}", "a".repeat(MAX_BYTES - base.len()));
        assert_eq!(at_limit.len(), MAX_BYTES);
        assert_eq!(check(&at_limit), Ok(()));
        assert!(check(&format!("{at_limit}a")).unwrap_err().contains("513 bytes; at most 512"));
        let long_label = format!("https://{}.example.com/", "a".repeat(64));
        assert!(check(&long_label).unwrap_err().contains("must be a DNS name"));
        let long_host = format!("https://{}/", vec!["a".repeat(60); 5].join("."));
        assert!(long_host.len() < MAX_BYTES && check(&long_host).unwrap_err().contains("must be a DNS name"));
    }
}
