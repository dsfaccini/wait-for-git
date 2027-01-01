use crate::ProtoError;

pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 72 * 3600;
pub const MIN_SETTLE_SECS: u64 = 0;
pub const MAX_SETTLE_SECS: u64 = 3600;
pub const MIN_WINDOW_SECS: u64 = 60;
pub const MAX_WINDOW_SECS: u64 = 30 * 60;
pub const MIN_QUIET_SECS: u64 = 1;
pub const MAX_QUIET_SECS: u64 = 86_400;

/// Parse a duration string composed of non-negative integer segments with
/// explicit `s`, `m`, `h`, or `d` suffixes (for example `30s`, `5m`, `1h30m`, `2d`).
pub fn parse_duration_secs(input: &str) -> Result<u64, ProtoError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ProtoError::InvalidDuration(input.to_owned()));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidDuration(format!(
            "'{input}' (expected s, m, h, or d suffix, e.g. '{trimmed}s')"
        )));
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut total: u64 = 0;
    let mut saw_segment = false;

    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return Err(ProtoError::InvalidDuration(input.to_owned()));
        }
        let value: u64 = trimmed[start..i]
            .parse()
            .map_err(|_| ProtoError::InvalidDuration(input.to_owned()))?;
        let unit = bytes[i];
        i += 1;
        let multiplier: u64 = match unit {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86_400,
            _ => return Err(ProtoError::InvalidDuration(input.to_owned())),
        };
        let segment = value
            .checked_mul(multiplier)
            .ok_or_else(|| ProtoError::InvalidDuration(input.to_owned()))?;
        total = total
            .checked_add(segment)
            .ok_or_else(|| ProtoError::InvalidDuration(input.to_owned()))?;
        saw_segment = true;
    }

    if !saw_segment {
        return Err(ProtoError::InvalidDuration(input.to_owned()));
    }
    Ok(total)
}

pub fn parse_timeout_secs(input: &str) -> Result<u64, ProtoError> {
    let secs = parse_duration_secs(input)?;
    if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&secs) {
        return Err(ProtoError::DurationOutOfRange {
            input: input.to_owned(),
            min_secs: MIN_TIMEOUT_SECS,
            max_secs: MAX_TIMEOUT_SECS,
        });
    }
    Ok(secs)
}

pub fn parse_settle_secs(input: &str) -> Result<u64, ProtoError> {
    let secs = parse_duration_secs(input)?;
    if !(MIN_SETTLE_SECS..=MAX_SETTLE_SECS).contains(&secs) {
        return Err(ProtoError::DurationOutOfRange {
            input: input.to_owned(),
            min_secs: MIN_SETTLE_SECS,
            max_secs: MAX_SETTLE_SECS,
        });
    }
    Ok(secs)
}

pub fn parse_window_secs(input: &str) -> Result<u64, ProtoError> {
    let secs = parse_duration_secs(input)?;
    if !(MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&secs) {
        return Err(ProtoError::DurationOutOfRange {
            input: input.to_owned(),
            min_secs: MIN_WINDOW_SECS,
            max_secs: MAX_WINDOW_SECS,
        });
    }
    Ok(secs)
}

pub fn parse_quiet_stream(input: &str) -> Result<crate::QuietStream, ProtoError> {
    match input.trim().to_ascii_lowercase().as_str() {
        "review" => Ok(crate::QuietStream::Review),
        "comments" => Ok(crate::QuietStream::Comments),
        "checks" => Ok(crate::QuietStream::Checks),
        "all" => Ok(crate::QuietStream::All),
        other => Err(ProtoError::InvalidFrame(format!(
            "invalid quiet stream '{other}' (expected review|comments|checks|all)"
        ))),
    }
}

pub fn parse_quiet_req(input: &str) -> Result<crate::QuietReq, ProtoError> {
    let trimmed = input.trim();
    let (stream_raw, dur_raw) = trimmed.split_once('=').ok_or_else(|| {
        ProtoError::InvalidFrame(format!(
            "invalid --quiet value '{input}' (expected <stream>=<duration>, e.g. review=2m)"
        ))
    })?;
    let stream = parse_quiet_stream(stream_raw)?;
    let seconds = parse_duration_secs(dur_raw)?;
    if !(MIN_QUIET_SECS..=MAX_QUIET_SECS).contains(&seconds) {
        return Err(ProtoError::DurationOutOfRange {
            input: dur_raw.to_owned(),
            min_secs: MIN_QUIET_SECS,
            max_secs: MAX_QUIET_SECS,
        });
    }
    Ok(crate::QuietReq { stream, seconds })
}

fn is_valid_github_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

pub fn validate_repo_slug(repo: &str) -> Result<String, ProtoError> {
    let trimmed = repo.trim();
    if trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('\\') {
        return Err(ProtoError::InvalidRepo(repo.to_owned()));
    }
    let mut parts = trimmed.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if parts.next().is_some() || !is_valid_github_segment(owner) || !is_valid_github_segment(name) {
        return Err(ProtoError::InvalidRepo(repo.to_owned()));
    }
    Ok(format!("{owner}/{name}"))
}

/// Extract and validate `owner/repo` from a GitHub HTTPS or SSH remote URL.
pub fn parse_github_repo_from_remote(remote: &str) -> Result<String, ProtoError> {
    let trimmed = remote.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(ProtoError::InvalidRemote(remote.to_owned()));
    }

    let path = if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("ssh://git@github.com/") {
        rest
    } else {
        return Err(ProtoError::InvalidRemote(remote.to_owned()));
    };

    let without_trailing_slash = path.strip_suffix('/').unwrap_or(path);
    let without_git = without_trailing_slash
        .strip_suffix(".git")
        .unwrap_or(without_trailing_slash);

    validate_repo_slug(without_git).map_err(|_| ProtoError::InvalidRemote(remote.to_owned()))
}

pub fn parse_cursor(input: &str) -> Result<u64, ProtoError> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("seq_")
        .ok_or_else(|| ProtoError::InvalidCursor(input.to_owned()))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidCursor(input.to_owned()));
    }
    rest.parse::<u64>()
        .map_err(|_| ProtoError::InvalidCursor(input.to_owned()))
}

#[must_use]
pub fn format_cursor(seq: u64) -> String {
    format!("seq_{seq}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuietHours {
    pub start_hour: u8,
    pub start_minute: u8,
    pub end_hour: u8,
    pub end_minute: u8,
    pub timezone: String,
}

fn parse_hhmm(raw: &str) -> Option<(u8, u8)> {
    let (h, m) = raw.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    if !h.bytes().all(|b| b.is_ascii_digit()) || !m.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hour: u8 = h.parse().ok()?;
    let minute: u8 = m.parse().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some((hour, minute))
}

pub fn parse_quiet_hours(input: &str) -> Result<QuietHours, ProtoError> {
    let trimmed = input.trim();
    let (window, tz) = trimmed
        .split_once(' ')
        .ok_or_else(|| ProtoError::InvalidQuietHours(input.to_owned()))?;
    let tz_trimmed = tz.trim();
    if tz_trimmed.is_empty()
        || tz_trimmed.contains(' ')
        || !tz_trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'+' | b'-'))
    {
        return Err(ProtoError::InvalidQuietHours(input.to_owned()));
    }
    let (start_s, end_s) = window
        .split_once('-')
        .ok_or_else(|| ProtoError::InvalidQuietHours(input.to_owned()))?;
    let (start_hour, start_minute) =
        parse_hhmm(start_s).ok_or_else(|| ProtoError::InvalidQuietHours(input.to_owned()))?;
    let (end_hour, end_minute) =
        parse_hhmm(end_s).ok_or_else(|| ProtoError::InvalidQuietHours(input.to_owned()))?;
    Ok(QuietHours {
        start_hour,
        start_minute,
        end_hour,
        end_minute,
        timezone: tz_trimmed.to_owned(),
    })
}

/// Validate a `wfg_` Machine Key, rejecting empty bodies, GitHub tokens, and control chars.
pub fn validate_machine_key(key: &str) -> Result<(), ProtoError> {
    if key
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProtoError::InvalidMachineKey(
            "machine key must not contain whitespace or control characters".to_owned(),
        ));
    }
    for prefix in ["ghu_", "ghp_", "gho_", "ghs_", "github_pat_"] {
        if key.starts_with(prefix) {
            return Err(ProtoError::InvalidMachineKey(
                "refusing raw GitHub token; expected a wfg_ Machine Key".to_owned(),
            ));
        }
    }
    let body = key.strip_prefix("wfg_").ok_or_else(|| {
        ProtoError::InvalidMachineKey("expected a wfg_ Machine Key prefix".to_owned())
    })?;
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ProtoError::InvalidMachineKey(
            "wfg_ Machine Key body must contain only [A-Za-z0-9_-]".to_owned(),
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "[::1]"
}

/// Validate a Gateway base URL: requires `https://` or `wss://` (allowing
/// plaintext `http://`/`ws://` only for explicit loopback hosts) and rejects
/// userinfo, query strings, fragments, and whitespace/control characters.
pub fn validate_gateway_url(raw: &str) -> Result<String, ProtoError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProtoError::InvalidGatewayUrl(
            "gateway URL must be non-empty without whitespace or control characters".to_owned(),
        ));
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err(ProtoError::InvalidGatewayUrl(
            "gateway URL must not contain userinfo, query strings, fragments, or backslashes"
                .to_owned(),
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| ProtoError::InvalidGatewayUrl("missing URL scheme".to_owned()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let is_plain = match scheme_lower.as_str() {
        "https" | "wss" => false,
        "http" | "ws" => true,
        _ => {
            return Err(ProtoError::InvalidGatewayUrl(format!(
                "unsupported scheme '{scheme}'"
            )));
        }
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(ProtoError::InvalidGatewayUrl("missing host".to_owned()));
    }
    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| ProtoError::InvalidGatewayUrl("unterminated IPv6 host".to_owned()))?;
        let host = format!("[{ipv6}]");
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ProtoError::InvalidGatewayUrl(
                "invalid host/port".to_owned(),
            ));
        };
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };
    if host.is_empty() {
        return Err(ProtoError::InvalidGatewayUrl("missing host".to_owned()));
    }
    if let Some(p) = port_opt
        && (p.is_empty() || p.parse::<u16>().is_err() || p == "0")
    {
        return Err(ProtoError::InvalidGatewayUrl("invalid port".to_owned()));
    }
    if is_plain && !is_loopback_host(&host) {
        return Err(ProtoError::InvalidGatewayUrl(
            "plaintext http:// and ws:// are allowed only for loopback hosts (localhost, 127.0.0.1, [::1])".to_owned(),
        ));
    }
    Ok(format!("{scheme_lower}://{rest}"))
}

/// Linear-time glob matching supporting `*` (any sequence) and `?` (single char).
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations_and_rejects_overflow_or_bad_bounds() {
        assert_eq!(parse_duration_secs("0s").expect("0s"), 0);
        assert_eq!(parse_duration_secs("30s").expect("30s"), 30);
        assert_eq!(parse_duration_secs("5m").expect("5m"), 300);
        assert_eq!(parse_duration_secs("1h30m").expect("1h30m"), 5400);
        assert_eq!(parse_duration_secs("2d").expect("2d"), 172_800);

        assert!(parse_duration_secs("").is_err());
        let bare_err = parse_duration_secs("15")
            .expect_err("bare digits should fail")
            .to_string();
        assert_eq!(
            bare_err,
            "invalid duration '15' (expected s, m, h, or d suffix, e.g. '15s')"
        );
        assert!(parse_duration_secs("30").is_err());
        assert!(parse_duration_secs("-5s").is_err());
        assert!(parse_duration_secs("5w").is_err());
        assert!(parse_duration_secs("99999999999999999999d").is_err());

        assert_eq!(parse_timeout_secs("1s").expect("min"), 1);
        assert_eq!(parse_timeout_secs("72h").expect("max"), 259_200);
        assert!(parse_timeout_secs("0s").is_err());
        assert!(parse_timeout_secs("73h").is_err());

        assert_eq!(parse_settle_secs("0s").expect("min"), 0);
        assert_eq!(parse_settle_secs("3600s").expect("max"), 3600);
        assert!(parse_settle_secs("3601s").is_err());

        assert_eq!(parse_window_secs("1m").expect("min"), 60);
        assert_eq!(parse_window_secs("30m").expect("max"), 1800);
        assert!(parse_window_secs("30s").is_err());
        assert!(parse_window_secs("31m").is_err());
    }

    #[test]
    fn parses_valid_and_rejects_invalid_github_remotes() {
        let valid = [
            ("https://github.com/owner/repo", "owner/repo"),
            ("https://github.com/owner/repo.git", "owner/repo"),
            ("git@github.com:owner/my_repo-1.2", "owner/my_repo-1.2"),
            ("git@github.com:owner/repo.git", "owner/repo"),
            ("ssh://git@github.com/owner/repo", "owner/repo"),
            ("ssh://git@github.com/owner/repo.git", "owner/repo"),
        ];
        for (raw, expected) in valid {
            assert_eq!(
                parse_github_repo_from_remote(raw).expect(raw),
                expected,
                "remote={raw}"
            );
        }

        let invalid = [
            "",
            "https://gitlab.com/owner/repo.git",
            "http://github.com/owner/repo.git",
            "https://github.com/owner/repo/extra",
            "https://github.com/owner/repo?foo=bar",
            "https://github.com/owner/repo#frag",
            "https://github.com/../repo.git",
            "https://github.com/owner/..",
            "https://github.com/owner/.",
            "git@github.com:owner",
            "https://github.com/owner/bad repo",
        ];
        for raw in invalid {
            assert!(
                parse_github_repo_from_remote(raw).is_err(),
                "should fail: {raw}"
            );
        }
    }

    #[test]
    fn validates_cursors_and_quiet_hours_and_globs() {
        assert_eq!(parse_cursor("seq_0").expect("seq_0"), 0);
        assert_eq!(parse_cursor("seq_42").expect("seq_42"), 42);
        assert_eq!(format_cursor(42), "seq_42");
        assert!(parse_cursor("42").is_err());
        assert!(parse_cursor("seq_").is_err());
        assert!(parse_cursor("seq_-1").is_err());
        assert!(parse_cursor("seq_42x").is_err());

        let qh = parse_quiet_hours("22:00-07:30 America/New_York").expect("quiet hours");
        assert_eq!(qh.start_hour, 22);
        assert_eq!(qh.end_minute, 30);
        assert_eq!(qh.timezone, "America/New_York");
        assert!(parse_quiet_hours("24:00-07:00 UTC").is_err());
        assert!(parse_quiet_hours("22:00-07:00").is_err());
        assert!(parse_quiet_hours("22:00-07:00 Bad TZ").is_err());

        assert!(glob_match("Gate: *", "Gate: Preview"));
        assert!(!glob_match("Gate: *", "CI: Test"));
        assert!(glob_match("ci/test-?", "ci/test-1"));
        assert!(!glob_match("ci/test-?", "ci/test-12"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn validates_gateway_urls_and_machine_keys() {
        assert_eq!(
            validate_gateway_url("https://waitforgit.dev/").expect("https"),
            "https://waitforgit.dev"
        );
        assert_eq!(
            validate_gateway_url("HTTPS://WAITFORGIT.DEV/").expect("uppercase https"),
            "https://WAITFORGIT.DEV"
        );
        assert!(validate_gateway_url("wss://example.com:8443/v1/connect").is_ok());
        assert!(validate_gateway_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_gateway_url("ws://localhost:8787/v1/connect").is_ok());
        assert!(validate_gateway_url("http://[::1]:8787").is_ok());

        for bad in [
            "",
            "http://example.com",
            "ws://example.com",
            "https://user:pass@example.com",
            "https://example.com?token=1",
            "https://example.com#frag",
            "https://example.com\r\nInjected: 1",
            "ftp://example.com",
            "https://example.com:99999",
            "https://example.com:0",
        ] {
            assert!(validate_gateway_url(bad).is_err(), "should reject {bad:?}");
        }

        assert!(validate_machine_key("wfg_abc123_DEF-456").is_ok());
        for bad in [
            "",
            "wfg_",
            "wfg_abc\n",
            "wfg_abc def",
            "ghu_secret",
            "ghp_secret",
            "gho_secret",
            "ghs_secret",
            "github_pat_secret",
            "other_key",
        ] {
            assert!(validate_machine_key(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn parses_quiet_reqs_and_rejects_invalid_streams_or_bounds() {
        let req = parse_quiet_req("review=2m").expect("valid quiet req");
        assert_eq!(req.stream, crate::QuietStream::Review);
        assert_eq!(req.seconds, 120);

        let all = parse_quiet_req("all=24h").expect("valid max quiet req");
        assert_eq!(all.stream, crate::QuietStream::All);
        assert_eq!(all.seconds, 86_400);

        assert!(parse_quiet_req("comments=1s").is_ok());
        assert!(parse_quiet_req("checks=30s").is_ok());
        assert!(parse_quiet_req("review=0s").is_err());
        assert!(parse_quiet_req("review=25h").is_err());
        assert!(parse_quiet_req("deploys=2m").is_err());
        assert!(parse_quiet_req("review").is_err());
    }
}
