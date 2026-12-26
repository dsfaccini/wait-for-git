use std::thread;
use std::time::{Duration, Instant};

use wfg_mux::{UpstreamError, http_post_form_json, http_post_json};
use wfg_proto::parse::{validate_gateway_url, validate_machine_key};
use wfg_proto::{
    AuthExchangeRequest, AuthExchangeResponse, DeviceCodeResponse, DeviceTokenResponse,
};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23li_placeholder_wfg_app";
pub const GITHUB_DEVICE_CODE_URL: &str = "https://github.com/login/device/code";
pub const GITHUB_ACCESS_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const MAX_DEVICE_EXPIRES_IN_SECS: u64 = 3600;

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
}

impl AuthFlowClient for HttpAuthFlowClient {
    fn request_device_code(
        &self,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceCodeResponse, UpstreamError> {
        http_post_form_json(
            GITHUB_DEVICE_CODE_URL,
            &[("client_id", client_id), ("scope", scope)],
            self.timeout,
        )
    }

    fn poll_device_token(
        &self,
        client_id: &str,
        device_code: &str,
    ) -> Result<DeviceTokenResponse, UpstreamError> {
        http_post_form_json(
            GITHUB_ACCESS_TOKEN_URL,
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
                let desc = resp.error_description.unwrap_or_default();
                return Err(format!("GitHub Device Flow error ({other}): {desc}"));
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
}
