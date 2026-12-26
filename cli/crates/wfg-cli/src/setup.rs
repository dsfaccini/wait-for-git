use std::thread;
use std::time::{Duration, Instant};

use wfg_mux::{UpstreamError, http_post_form_json, http_post_json, sanitize_error_detail};
use wfg_proto::parse::{validate_gateway_url, validate_machine_key};
use wfg_proto::{
    AuthExchangeRequest, AuthExchangeResponse, DeviceCodeResponse, DeviceTokenResponse,
};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23li_placeholder_wfg_app";
pub const DEFAULT_GITHUB_OAUTH_BASE_URL: &str = "https://github.com";
const MAX_DEVICE_EXPIRES_IN_SECS: u64 = 3600;

/// Validate an optional GitHub OAuth base URL override (`WFG_GITHUB_OAUTH_BASE_URL`),
/// defaulting to `https://github.com`.
pub fn resolve_github_oauth_base_url(override_url: Option<&str>) -> Result<String, UpstreamError> {
    match override_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let validated = validate_gateway_url(raw)
                .map_err(|e| UpstreamError::Unavailable(format!("invalid OAuth base URL: {e}")))?;
            let Some((scheme, rest)) = validated.split_once("://") else {
                return Err(UpstreamError::Unavailable(
                    "OAuth base URL must use https:// (or loopback http://)".to_owned(),
                ));
            };
            if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
                return Err(UpstreamError::Unavailable(
                    "OAuth base URL must use https:// (or loopback http://)".to_owned(),
                ));
            }
            if rest.contains('/') {
                return Err(UpstreamError::Unavailable(
                    "OAuth base URL must be an origin without path segments".to_owned(),
                ));
            }
            Ok(validated)
        }
        None => Ok(DEFAULT_GITHUB_OAUTH_BASE_URL.to_owned()),
    }
}

/// Abstraction over the HTTP steps of GitHub Device Flow + one-time `/v1/auth/exchange`
/// so the full state machine is deterministically unit-testable offline.
pub trait AuthFlowClient {
    fn request_device_code(
        &self,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceCodeResponse, UpstreamError>;
    fn poll_device_token(
        &self,
        client_id: &str,
        device_code: &str,
    ) -> Result<DeviceTokenResponse, UpstreamError>;
    fn exchange_token(
        &self,
        gateway_url: &str,
        github_access_token: &str,
        label: Option<&str>,
    ) -> Result<AuthExchangeResponse, UpstreamError>;
}

pub struct HttpAuthFlowClient {
    pub timeout: Duration,
    pub oauth_base_url: Option<String>,
}

impl HttpAuthFlowClient {
    fn resolved_oauth_base(&self) -> Result<String, UpstreamError> {
        resolve_github_oauth_base_url(self.oauth_base_url.as_deref())
    }
}

impl AuthFlowClient for HttpAuthFlowClient {
    fn request_device_code(
        &self,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceCodeResponse, UpstreamError> {
        let base = self.resolved_oauth_base()?;
        let url = format!("{base}/login/device/code");
        http_post_form_json(
            &url,
            &[("client_id", client_id), ("scope", scope)],
            self.timeout,
        )
    }

    fn poll_device_token(
        &self,
        client_id: &str,
        device_code: &str,
    ) -> Result<DeviceTokenResponse, UpstreamError> {
        let base = self.resolved_oauth_base()?;
        let url = format!("{base}/login/oauth/access_token");
        http_post_form_json(
            &url,
            &[
                ("client_id", client_id),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ],
            self.timeout,
        )
    }

    fn exchange_token(
        &self,
        gateway_url: &str,
        github_access_token: &str,
        label: Option<&str>,
    ) -> Result<AuthExchangeResponse, UpstreamError> {
        let base = validate_gateway_url(gateway_url)
            .map_err(|e| UpstreamError::Unavailable(e.to_string()))?;
        let url = format!("{base}/v1/auth/exchange");
        let mut body = AuthExchangeRequest {
            github_access_token: github_access_token.to_owned(),
            label: label.map(str::to_owned),
        };
        let result = http_post_json(&url, &body, None, self.timeout);
        body.github_access_token.zeroize();
        result
    }
}

/// Run the GitHub OAuth Device Flow state machine, perform the one-time exchange
/// for a `wfg_` Machine Key, and zeroize the `ghu_` token buffer immediately in memory.
pub fn run_device_flow_exchange<
    C: AuthFlowClient,
    F: FnMut(&DeviceCodeResponse),
    S: FnMut(Duration),
>(
    client: &C,
    gateway_url: &str,
    client_id: &str,
    mut on_code: F,
    mut sleep_fn: S,
) -> Result<AuthExchangeResponse, String> {
    let validated_url = validate_gateway_url(gateway_url).map_err(|e| e.to_string())?;
    let code = client
        .request_device_code(client_id, "read:user")
        .map_err(|e| format!("failed to start GitHub Device Flow: {e}"))?;
    on_code(&code);

    let mut interval_secs = code.interval.clamp(1, 300);
    let capped_expires = code.expires_in.clamp(1, MAX_DEVICE_EXPIRES_IN_SECS);
    let expires_at = Instant::now()
        .checked_add(Duration::from_secs(capped_expires))
        .ok_or_else(|| "invalid device flow expiry duration".to_owned())?;

    let ghu_token = loop {
        if Instant::now() >= expires_at {
            return Err("GitHub Device Flow code expired before authorization".to_owned());
        }
        sleep_fn(Duration::from_secs(interval_secs));
        let resp = client
            .poll_device_token(client_id, &code.device_code)
            .map_err(|e| format!("Device Flow poll failed: {e}"))?;

        if let Some(token) = resp.access_token {
            break Zeroizing::new(token);
        }
        match resp.error.as_deref() {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval_secs = resp
                    .interval
                    .unwrap_or(interval_secs.saturating_add(5))
                    .clamp(1, 300);
                continue;
            }
            Some("expired_token") => {
                return Err("GitHub Device Flow code expired".to_owned());
            }
            Some("access_denied") => {
                return Err("GitHub Device Flow authorization denied by user".to_owned());
            }
            Some(other) => {
                let desc = sanitize_error_detail(&resp.error_description.unwrap_or_default());
                let code_clean = sanitize_error_detail(other);
                return Err(format!("GitHub Device Flow error ({code_clean}): {desc}"));
            }
            None => {
                return Err("GitHub Device Flow returned neither token nor error".to_owned());
            }
        }
    };

    let response = client
        .exchange_token(&validated_url, ghu_token.as_str(), Some("wfg-cli"))
        .map_err(|e| format!("token exchange failed: {e}"))?;
    drop(ghu_token);
    validate_machine_key(&response.token).map_err(|e| format!("invalid exchanged key: {e}"))?;
    Ok(response)
}

pub fn default_sleep(duration: Duration) {
    thread::sleep(duration);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    struct FakeAuthClient {
        polls: RefCell<VecDeque<DeviceTokenResponse>>,
        exchange_ok: bool,
        saw_ghu: RefCell<bool>,
        expires_in: u64,
    }

    impl AuthFlowClient for FakeAuthClient {
        fn request_device_code(
            &self,
            _client_id: &str,
            _scope: &str,
        ) -> Result<DeviceCodeResponse, UpstreamError> {
            Ok(DeviceCodeResponse {
                device_code: "dev-code".to_owned(),
                user_code: "ABCD-1234".to_owned(),
                verification_uri: "https://github.com/login/device".to_owned(),
                expires_in: self.expires_in,
                interval: 1,
            })
        }

        fn poll_device_token(
            &self,
            _client_id: &str,
            _device_code: &str,
        ) -> Result<DeviceTokenResponse, UpstreamError> {
            Ok(self
                .polls
                .borrow_mut()
                .pop_front()
                .expect("queued poll response"))
        }

        fn exchange_token(
            &self,
            _gateway_url: &str,
            github_access_token: &str,
            _label: Option<&str>,
        ) -> Result<AuthExchangeResponse, UpstreamError> {
            *self.saw_ghu.borrow_mut() = github_access_token.starts_with("ghu_");
            if self.exchange_ok {
                Ok(AuthExchangeResponse {
                    token: "wfg_test_machine_key_value".to_owned(),
                    key: None,
                    key_id: Some("k1".to_owned()),
                    login: Some("octocat".to_owned()),
                    expires_at: None,
                    gateway_url: Some("https://waitforgit.dev".to_owned()),
                })
            } else {
                Err(UpstreamError::AuthFailed("rejected".to_owned()))
            }
        }
    }

    #[test]
    fn handles_pending_slow_down_and_caps_huge_expires_in() {
        let client = FakeAuthClient {
            polls: RefCell::new(VecDeque::from([
                DeviceTokenResponse {
                    access_token: None,
                    token_type: None,
                    scope: None,
                    error: Some("authorization_pending".to_owned()),
                    error_description: None,
                    interval: None,
                },
                DeviceTokenResponse {
                    access_token: None,
                    token_type: None,
                    scope: None,
                    error: Some("slow_down".to_owned()),
                    error_description: None,
                    interval: Some(7),
                },
                DeviceTokenResponse {
                    access_token: Some("ghu_ephemeral_token".to_owned()),
                    token_type: Some("bearer".to_owned()),
                    scope: Some("read:user".to_owned()),
                    error: None,
                    error_description: None,
                    interval: None,
                },
            ])),
            exchange_ok: true,
            saw_ghu: RefCell::new(false),
            expires_in: u64::MAX,
        };

        let mut sleeps = Vec::new();
        let mut shown_code = None;
        let res = run_device_flow_exchange(
            &client,
            "https://waitforgit.dev",
            "client-id",
            |c| shown_code = Some(c.user_code.clone()),
            |d| sleeps.push(d.as_secs()),
        )
        .expect("exchange ok");

        assert_eq!(shown_code.as_deref(), Some("ABCD-1234"));
        assert_eq!(sleeps, vec![1, 1, 7]);
        assert!(*client.saw_ghu.borrow());
        assert_eq!(res.token, "wfg_test_machine_key_value");
    }

    #[test]
    fn rejects_access_denied_and_expired_token_and_insecure_gateway() {
        for err_name in ["access_denied", "expired_token"] {
            let client = FakeAuthClient {
                polls: RefCell::new(VecDeque::from([DeviceTokenResponse {
                    access_token: None,
                    token_type: None,
                    scope: None,
                    error: Some(err_name.to_owned()),
                    error_description: None,
                    interval: None,
                }])),
                exchange_ok: true,
                saw_ghu: RefCell::new(false),
                expires_in: 60,
            };
            let err = run_device_flow_exchange(
                &client,
                "https://waitforgit.dev",
                "client-id",
                |_| {},
                |_| {},
            )
            .expect_err("must fail");
            assert!(err.contains("expired") || err.contains("denied"));
        }

        let client = FakeAuthClient {
            polls: RefCell::new(VecDeque::new()),
            exchange_ok: true,
            saw_ghu: RefCell::new(false),
            expires_in: 60,
        };
        assert!(
            run_device_flow_exchange(
                &client,
                "http://insecure.example.com",
                "cid",
                |_| {},
                |_| {}
            )
            .is_err()
        );
    }

    #[test]
    fn resolves_and_validates_github_oauth_base_url() {
        assert_eq!(
            resolve_github_oauth_base_url(None).expect("default"),
            DEFAULT_GITHUB_OAUTH_BASE_URL
        );
        assert_eq!(
            resolve_github_oauth_base_url(Some("   ")).expect("empty default"),
            DEFAULT_GITHUB_OAUTH_BASE_URL
        );
        assert_eq!(
            resolve_github_oauth_base_url(Some("http://127.0.0.1:9999/")).expect("loopback"),
            "http://127.0.0.1:9999"
        );
        assert_eq!(
            resolve_github_oauth_base_url(Some("https://github.example.com/")).expect("https"),
            "https://github.example.com"
        );
        assert_eq!(
            resolve_github_oauth_base_url(Some("HTTPS://github.example.com/")).expect("upper"),
            "https://github.example.com"
        );
        for bad in [
            "http://github.example.com",
            "wss://github.example.com",
            "ws://127.0.0.1:9999",
            "https://github.example.com/subpath",
            "https://user:pass@github.example.com",
            "https://github.example.com?foo=bar",
            "https://github.example.com#frag",
        ] {
            assert!(
                resolve_github_oauth_base_url(Some(bad)).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn http_auth_flow_client_uses_loopback_oauth_base_url() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let mut seen_paths = Vec::new();
            for response_body in [
                r#"{"device_code":"dc1","user_code":"AAAA-BBBB","verification_uri":"http://127.0.0.1/device","expires_in":600,"interval":1}"#,
                r#"{"access_token":"ghu_loopback_token","token_type":"bearer","scope":"read:user"}"#,
            ] {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).expect("read");
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("").to_owned();
                seen_paths.push(first_line);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
            seen_paths
        });

        let client = HttpAuthFlowClient {
            timeout: Duration::from_secs(2),
            oauth_base_url: Some(format!("http://{addr}")),
        };
        let code = client
            .request_device_code("cid", "read:user")
            .expect("device code");
        assert_eq!(code.user_code, "AAAA-BBBB");
        let tok = client
            .poll_device_token("cid", &code.device_code)
            .expect("poll");
        assert_eq!(tok.access_token.as_deref(), Some("ghu_loopback_token"));
        let paths = handle.join().expect("server");
        assert!(paths[0].starts_with("POST /login/device/code "));
        assert!(paths[1].starts_with("POST /login/oauth/access_token "));
    }
}
