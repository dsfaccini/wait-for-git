use std::process::ExitCode as ProcessExitCode;
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use wfg_mux::{
    HttpApiError, build_wire_wait_target, http_delete_json_status, http_get_json_status,
    http_post_json_status, sanitize_error_detail,
};
use wfg_proto::detached::{
    AddDestinationRequest, AddDestinationResponse, CancelDetachedWaitResponse,
    CreateDetachedWaitRequest, CreateDetachedWaitResponse, InboxAckRequest, InboxAckResponse,
    InboxClaimRequest, InboxClaimResponse, ListDestinationsResponse, ListDetachedWaitsResponse,
    ListInboxResponse, RemoveDestinationResponse, VerifyDestinationRequest,
    VerifyDestinationResponse,
};
use wfg_proto::parse::{parse_duration_secs, validate_gateway_url};
use wfg_proto::{ExitCode, WaitSpec};

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_LEASE_SECS: u64 = 15;
const MAX_LEASE_SECS: u64 = 600;
const MIN_MAX_ITEMS: usize = 1;
const MAX_MAX_ITEMS: usize = 20;

#[derive(Debug, Clone, Default)]
pub struct DetachOptions {
    pub detach: bool,
    pub destination: Option<String>,
    pub intent_id: Option<String>,
    pub label: Option<String>,
    pub until_action: bool,
}

impl DetachOptions {
    pub fn validate(&self) -> Result<(), String> {
        if !self.detach {
            if self.destination.is_some() {
                return Err("--destination requires --detach".to_owned());
            }
            if self.intent_id.is_some() {
                return Err("--intent-id requires --detach".to_owned());
            }
            if self.label.is_some() {
                return Err("--label requires --detach".to_owned());
            }
            if self.until_action {
                return Err("--until-action requires --detach".to_owned());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct WaitsArgs {
    #[command(subcommand)]
    pub action: WaitsCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum WaitStatusArg {
    Active,
    Completed,
    Cancelled,
    All,
}

impl WaitStatusArg {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum WaitsCommand {
    /// List detached waits for a repository.
    List {
        /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
        #[arg(long)]
        repo: Option<String>,
        /// Filter by wait status.
        #[arg(long, value_enum, default_value_t = WaitStatusArg::All)]
        status: WaitStatusArg,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Cancel an active detached wait by ID.
    Cancel {
        /// Detached wait ID (`dw_...`).
        wait_id: String,
        /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct InboxArgs {
    #[command(subcommand)]
    pub action: InboxCommand,
}

#[derive(Debug, Subcommand)]
pub enum InboxCommand {
    /// List pull-inbox items for a repository.
    List {
        /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
        #[arg(long)]
        repo: Option<String>,
        /// Include already-acknowledged items.
        #[arg(long)]
        include_acked: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Claim one or more unacked pull-inbox items with a fenced lease.
    Claim {
        /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
        #[arg(long)]
        repo: Option<String>,
        /// Consumer identifier recorded as lease holder.
        #[arg(long)]
        consumer: Option<String>,
        /// Lease duration (`15s..=10m`, default `60s`).
        #[arg(long, default_value = "60s")]
        lease: String,
        /// Maximum number of items to claim (`1..=20`, default `1`).
        #[arg(long, default_value_t = 1)]
        max_items: usize,
        /// Claim only the item produced by the specified detached wait ID.
        #[arg(long)]
        wait_id: Option<String>,
        /// Acknowledge every claimed item immediately after claiming.
        #[arg(long)]
        ack: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge a claimed pull-inbox item using its lease generation.
    Ack {
        /// Inbox item ID (`inb_...`).
        inbox_id: String,
        /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
        #[arg(long)]
        repo: Option<String>,
        /// Positive lease generation returned when claiming the item.
        #[arg(long)]
        generation: u64,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct DestinationsArgs {
    #[command(subcommand)]
    pub action: DestinationsCommand,
}

#[derive(Debug, Subcommand)]
pub enum DestinationsCommand {
    /// Register a new wakeup destination URL and receive its domain verification challenge.
    Add {
        /// HTTPS wakeup destination URL (port 443, public host only).
        url: String,
        /// Optional human-readable label.
        #[arg(long)]
        label: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify domain ownership for a pending wakeup destination and receive its signing secret once.
    Verify {
        /// Wakeup destination ID (`dst_...`).
        destination_id: String,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List wakeup destinations registered to this account.
    List {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable and remove a wakeup destination.
    Remove {
        /// Wakeup destination ID (`dst_...`).
        destination_id: String,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[must_use]
pub fn exit_code_for_http_error(err: &HttpApiError) -> ExitCode {
    match err.status {
        Some(401 | 403 | 500..=599) | None => ExitCode::Unavailable,
        Some(409 | 429) => ExitCode::Blocked,
        Some(_) => ExitCode::UsageError,
    }
}

pub fn emit_http_error(err: &HttpApiError, json: bool) -> ProcessExitCode {
    let code = exit_code_for_http_error(err);
    let sanitized = sanitize_error_detail(&err.message);
    if json {
        let mut obj = serde_json::json!({
            "error": err.error_code.clone().unwrap_or_else(|| "request_failed".to_owned()),
            "detail": sanitized,
            "exitCode": code.as_u8(),
        });
        if let Some(status) = err.status
            && let Some(map) = obj.as_object_mut()
        {
            map.insert("status".to_owned(), serde_json::json!(status));
        }
        println!("{obj}");
    } else {
        eprintln!("wfg: {sanitized}");
    }
    ProcessExitCode::from(code.as_u8())
}

pub fn emit_simple_error(code: ExitCode, err_key: &str, msg: &str, json: bool) -> ProcessExitCode {
    let sanitized = sanitize_error_detail(msg);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "error": err_key,
                "detail": sanitized,
                "exitCode": code.as_u8(),
            })
        );
    } else {
        eprintln!("wfg: {sanitized}");
    }
    ProcessExitCode::from(code.as_u8())
}

#[must_use]
pub fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn parse_lease_seconds(raw: &str) -> Result<u64, String> {
    let secs = parse_duration_secs(raw).map_err(|e| e.to_string())?;
    if !(MIN_LEASE_SECS..=MAX_LEASE_SECS).contains(&secs) {
        return Err(format!(
            "lease duration '{raw}' out of range (expected {MIN_LEASE_SECS}s..={MAX_LEASE_SECS}s)"
        ));
    }
    Ok(secs)
}

pub fn validate_max_items(max_items: usize) -> Result<usize, String> {
    if !(MIN_MAX_ITEMS..=MAX_MAX_ITEMS).contains(&max_items) {
        return Err(format!(
            "--max-items {max_items} out of range (expected {MIN_MAX_ITEMS}..={MAX_MAX_ITEMS})"
        ));
    }
    Ok(max_items)
}

#[must_use]
pub fn default_consumer_id() -> String {
    format!("wfg-cli-{}", std::process::id())
}

fn normalized_base_url(gateway_url: &str) -> Result<String, HttpApiError> {
    validate_gateway_url(gateway_url).map_err(|e| HttpApiError {
        status: None,
        error_code: Some("invalid_gateway_url".to_owned()),
        message: e.to_string(),
    })
}

pub fn register_detached_wait_http(
    gateway_url: &str,
    api_key: &str,
    spec: &WaitSpec,
    opts: &DetachOptions,
    next_action: Option<serde_json::Value>,
    json: bool,
) -> ProcessExitCode {
    if let Err(msg) = opts.validate() {
        return emit_simple_error(ExitCode::UsageError, "invalid_flags", &msg, json);
    }
    let Some(wire_target) = build_wire_wait_target(spec) else {
        return emit_simple_error(
            ExitCode::UsageError,
            "unsupported_target",
            "failed to compile wait target for detached registration",
            json,
        );
    };
    let target_json = match serde_json::to_value(wire_target) {
        Ok(v) => v,
        Err(e) => {
            return emit_simple_error(
                ExitCode::UsageError,
                "serialize_error",
                &format!("failed to serialize wait target: {e}"),
                json,
            );
        }
    };
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let req = CreateDetachedWaitRequest {
        repo: spec.repo.clone(),
        target: target_json,
        timeout_seconds: spec.timeout_secs,
        client_intent_id: opts.intent_id.clone(),
        label: opts.label.clone(),
        destination_id: opts.destination.clone(),
    };
    let resp: CreateDetachedWaitResponse = match http_post_json_status(
        &format!("{base}/v1/waits"),
        &req,
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        let mut value = serde_json::to_value(&resp).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(action) = next_action
            && let Some(map) = value.as_object_mut()
        {
            map.insert("nextAction".to_owned(), action);
        }
        println!("{value}");
    } else {
        let mut line = format!(
            "DETACHED wait={} repo={} status={} deduplicated={}",
            resp.wait.wait_id,
            resp.wait.repo,
            resp.wait.status.as_str(),
            resp.deduplicated
        );
        if let Some(inbox_id) = &resp.wait.inbox_id {
            line.push_str(&format!(" inbox={inbox_id}"));
        }
        if let Some(action) = next_action {
            line.push_str(&format!(" nextAction={action}"));
        }
        println!("{line}");
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_waits_list(
    gateway_url: &str,
    api_key: &str,
    repo: &str,
    status: WaitStatusArg,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let url = format!(
        "{base}/v1/waits?repo={}&status={}",
        encode_query_component(repo),
        status.as_str()
    );
    let resp: ListDetachedWaitsResponse =
        match http_get_json_status(&url, Some(api_key), HTTP_TIMEOUT) {
            Ok(r) => r,
            Err(e) => return emit_http_error(&e, json),
        };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"waits":[]}"#.to_owned())
        );
    } else if resp.waits.is_empty() {
        println!("NO_WAITS repo={repo}");
    } else {
        for wait in &resp.waits {
            println!(
                "{} {} status={}{}",
                wait.wait_id,
                wait.repo,
                wait.status.as_str(),
                wait.inbox_id
                    .as_deref()
                    .map(|id| format!(" inbox={id}"))
                    .unwrap_or_default()
            );
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_waits_cancel(
    gateway_url: &str,
    api_key: &str,
    repo: &str,
    wait_id: &str,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let url = format!(
        "{base}/v1/waits?repo={}&id={}",
        encode_query_component(repo),
        encode_query_component(wait_id)
    );
    let resp: CancelDetachedWaitResponse =
        match http_delete_json_status(&url, Some(api_key), HTTP_TIMEOUT) {
            Ok(r) => r,
            Err(e) => return emit_http_error(&e, json),
        };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"cancelled":true}"#.to_owned())
        );
    } else {
        println!(
            "CANCELLED wait={} repo={} status={}",
            resp.wait.wait_id,
            resp.wait.repo,
            resp.wait.status.as_str()
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_inbox_list(
    gateway_url: &str,
    api_key: &str,
    repo: &str,
    include_acked: bool,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let url = format!(
        "{base}/v1/inbox?repo={}&include_acked={}",
        encode_query_component(repo),
        if include_acked { "true" } else { "false" }
    );
    let resp: ListInboxResponse = match http_get_json_status(&url, Some(api_key), HTTP_TIMEOUT) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"items":[]}"#.to_owned())
        );
    } else if resp.items.is_empty() {
        println!("EMPTY repo={repo}");
    } else {
        for item in &resp.items {
            println!(
                "{} wait={} verdict={} gen={} acked={} delivery={}",
                item.inbox_id,
                item.wait_id,
                item.verdict.verdict.as_str(),
                item.lease_generation,
                item.acked_at_ms.is_some(),
                item.delivery_status.as_str()
            );
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

#[allow(clippy::too_many_arguments)]
pub fn run_inbox_claim(
    gateway_url: &str,
    api_key: &str,
    repo: &str,
    consumer: Option<&str>,
    lease_raw: &str,
    max_items: usize,
    wait_id: Option<String>,
    ack: bool,
    json: bool,
) -> ProcessExitCode {
    let lease_seconds = match parse_lease_seconds(lease_raw) {
        Ok(s) => s,
        Err(msg) => return emit_simple_error(ExitCode::UsageError, "invalid_lease", &msg, json),
    };
    let max_items = match validate_max_items(max_items) {
        Ok(n) => n,
        Err(msg) => {
            return emit_simple_error(ExitCode::UsageError, "invalid_max_items", &msg, json);
        }
    };
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let consumer_id = consumer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(default_consumer_id, str::to_owned);
    let req = InboxClaimRequest {
        action: "claim".to_owned(),
        repo: repo.to_owned(),
        consumer_id,
        lease_seconds,
        max_items,
        wait_id,
    };
    let resp: InboxClaimResponse = match http_post_json_status(
        &format!("{base}/v1/inbox"),
        &req,
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if resp.items.is_empty() {
        if json {
            println!("{}", serde_json::json!({ "items": [], "claimed": 0 }));
        } else {
            println!("EMPTY");
        }
        return ProcessExitCode::from(ExitCode::Timeout.as_u8());
    }
    let mut final_items = resp.items;
    let mut acked_all = false;
    if ack {
        let mut updated_items = Vec::with_capacity(final_items.len());
        for item in &final_items {
            let ack_req = InboxAckRequest {
                action: "ack".to_owned(),
                repo: repo.to_owned(),
                inbox_id: item.inbox_id.clone(),
                lease_generation: item.lease_generation,
            };
            let ack_resp: InboxAckResponse = match http_post_json_status(
                &format!("{base}/v1/inbox"),
                &ack_req,
                Some(api_key),
                HTTP_TIMEOUT,
            ) {
                Ok(r) => r,
                Err(e) => return emit_http_error(&e, json),
            };
            updated_items.push(ack_resp.item);
        }
        final_items = updated_items;
        acked_all = true;
    }
    if json {
        println!(
            "{}",
            serde_json::json!({
                "items": final_items,
                "claimed": final_items.len(),
                "acked": acked_all,
            })
        );
    } else {
        for item in &final_items {
            println!(
                "CLAIMED {} wait={} verdict={} exit={} gen={} acked={}",
                item.inbox_id,
                item.wait_id,
                item.verdict.verdict.as_str(),
                item.verdict.exit_code,
                item.lease_generation,
                item.acked_at_ms.is_some()
            );
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_inbox_ack(
    gateway_url: &str,
    api_key: &str,
    repo: &str,
    inbox_id: &str,
    generation: u64,
    json: bool,
) -> ProcessExitCode {
    if generation == 0 {
        return emit_simple_error(
            ExitCode::UsageError,
            "invalid_generation",
            "--generation must be >= 1",
            json,
        );
    }
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let req = InboxAckRequest {
        action: "ack".to_owned(),
        repo: repo.to_owned(),
        inbox_id: inbox_id.to_owned(),
        lease_generation: generation,
    };
    let resp: InboxAckResponse = match http_post_json_status(
        &format!("{base}/v1/inbox"),
        &req,
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"acked":true}"#.to_owned())
        );
    } else {
        println!(
            "ACKED {} gen={} alreadyAcked={}",
            resp.item.inbox_id, resp.item.lease_generation, resp.already_acked
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_destinations_add(
    gateway_url: &str,
    api_key: &str,
    url: &str,
    label: Option<String>,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let req = AddDestinationRequest {
        action: "add".to_owned(),
        url: url.to_owned(),
        label,
    };
    let resp: AddDestinationResponse = match http_post_json_status(
        &format!("{base}/v1/destinations"),
        &req,
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!(
            "DESTINATION {} status={} challengeUrl={} challengeToken={}",
            resp.destination.destination_id,
            resp.destination.status.as_str(),
            resp.challenge_url,
            resp.challenge_token
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_destinations_verify(
    gateway_url: &str,
    api_key: &str,
    destination_id: &str,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let req = VerifyDestinationRequest {
        action: "verify".to_owned(),
        destination_id: destination_id.to_owned(),
    };
    let resp: VerifyDestinationResponse = match http_post_json_status(
        &format!("{base}/v1/destinations"),
        &req,
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!(
            "VERIFIED {} host={} signingSecret={}",
            resp.destination.destination_id, resp.destination.host, resp.signing_secret
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_destinations_list(gateway_url: &str, api_key: &str, json: bool) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let resp: ListDestinationsResponse = match http_get_json_status(
        &format!("{base}/v1/destinations"),
        Some(api_key),
        HTTP_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => return emit_http_error(&e, json),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"destinations":[]}"#.to_owned())
        );
    } else if resp.destinations.is_empty() {
        println!("NO_DESTINATIONS");
    } else {
        for dest in &resp.destinations {
            println!(
                "{} {} status={} label={}",
                dest.destination_id,
                dest.url,
                dest.status.as_str(),
                dest.label
            );
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

pub fn run_destinations_remove(
    gateway_url: &str,
    api_key: &str,
    destination_id: &str,
    json: bool,
) -> ProcessExitCode {
    let base = match normalized_base_url(gateway_url) {
        Ok(b) => b,
        Err(e) => return emit_http_error(&e, json),
    };
    let url = format!(
        "{base}/v1/destinations?id={}",
        encode_query_component(destination_id)
    );
    let resp: RemoveDestinationResponse =
        match http_delete_json_status(&url, Some(api_key), HTTP_TIMEOUT) {
            Ok(r) => r,
            Err(e) => return emit_http_error(&e, json),
        };
    if json {
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"disabled":true}"#.to_owned())
        );
    } else {
        println!(
            "REMOVED {} status={}",
            resp.destination.destination_id,
            resp.destination.status.as_str()
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_options_require_detach_flag() {
        let ok = DetachOptions::default();
        assert!(ok.validate().is_ok());

        for bad in [
            DetachOptions {
                destination: Some("dst_1".to_owned()),
                ..DetachOptions::default()
            },
            DetachOptions {
                intent_id: Some("i-1".to_owned()),
                ..DetachOptions::default()
            },
            DetachOptions {
                label: Some("lbl".to_owned()),
                ..DetachOptions::default()
            },
            DetachOptions {
                until_action: true,
                ..DetachOptions::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn lease_and_max_items_bounds() {
        assert_eq!(parse_lease_seconds("15s").expect("min"), 15);
        assert_eq!(parse_lease_seconds("10m").expect("max"), 600);
        assert!(parse_lease_seconds("14s").is_err());
        assert!(parse_lease_seconds("601s").is_err());

        assert_eq!(validate_max_items(1).expect("min"), 1);
        assert_eq!(validate_max_items(20).expect("max"), 20);
        assert!(validate_max_items(0).is_err());
        assert!(validate_max_items(21).is_err());
    }

    #[test]
    fn http_error_maps_to_semantic_exit_codes() {
        let mk = |status| HttpApiError {
            status,
            error_code: None,
            message: "err".to_owned(),
        };
        assert_eq!(
            exit_code_for_http_error(&mk(Some(401))),
            ExitCode::Unavailable
        );
        assert_eq!(
            exit_code_for_http_error(&mk(Some(403))),
            ExitCode::Unavailable
        );
        assert_eq!(
            exit_code_for_http_error(&mk(Some(503))),
            ExitCode::Unavailable
        );
        assert_eq!(exit_code_for_http_error(&mk(None)), ExitCode::Unavailable);
        assert_eq!(exit_code_for_http_error(&mk(Some(409))), ExitCode::Blocked);
        assert_eq!(exit_code_for_http_error(&mk(Some(429))), ExitCode::Blocked);
        assert_eq!(
            exit_code_for_http_error(&mk(Some(400))),
            ExitCode::UsageError
        );
        assert_eq!(
            exit_code_for_http_error(&mk(Some(404))),
            ExitCode::UsageError
        );
        assert_eq!(
            exit_code_for_http_error(&mk(Some(410))),
            ExitCode::UsageError
        );
        assert_eq!(
            exit_code_for_http_error(&mk(Some(422))),
            ExitCode::UsageError
        );
    }
}
