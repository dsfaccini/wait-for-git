use std::fmt;
use std::io::{BufRead, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod eval;
pub mod parse;

pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;
pub const ROTATE_CLOSE_CODE: u16 = 4001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    InvalidDuration(String),
    DurationOutOfRange {
        input: String,
        min_secs: u64,
        max_secs: u64,
    },
    InvalidRepo(String),
    InvalidRemote(String),
    InvalidCursor(String),
    InvalidQuietHours(String),
    InvalidGatewayUrl(String),
    InvalidMachineKey(String),
    FrameTooLarge {
        max_bytes: usize,
    },
    InvalidFrame(String),
    Io(String),
    InvalidExitCode(u8),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDuration(s) => write!(f, "invalid duration: {s}"),
            Self::DurationOutOfRange {
                input,
                min_secs,
                max_secs,
            } => write!(
                f,
                "duration '{input}' out of range (expected {min_secs}s..={max_secs}s)"
            ),
            Self::InvalidRepo(s) => {
                write!(f, "invalid repository slug '{s}' (expected owner/repo)")
            }
            Self::InvalidRemote(s) => write!(f, "unsupported or invalid GitHub remote '{s}'"),
            Self::InvalidCursor(s) => write!(f, "invalid sequence cursor '{s}' (expected seq_<n>)"),
            Self::InvalidQuietHours(s) => {
                write!(f, "invalid quiet hours '{s}' (expected HH:MM-HH:MM TZ)")
            }
            Self::InvalidGatewayUrl(s) => write!(f, "invalid gateway URL: {s}"),
            Self::InvalidMachineKey(s) => write!(f, "invalid machine key: {s}"),
            Self::FrameTooLarge { max_bytes } => {
                write!(f, "IPC frame exceeded maximum size of {max_bytes} bytes")
            }
            Self::InvalidFrame(s) => write!(f, "invalid IPC frame: {s}"),
            Self::Io(s) => write!(f, "I/O error: {s}"),
            Self::InvalidExitCode(code) => write!(f, "invalid exit code: {code} (expected 0..=6)"),
        }
    }
}

impl std::error::Error for ProtoError {}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExitCode {
    Match = 0,
    NegativeVerdict = 1,
    UsageError = 2,
    Blocked = 3,
    Timeout = 4,
    Superseded = 5,
    Unavailable = 6,
}

impl ExitCode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ExitCode {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Match),
            1 => Ok(Self::NegativeVerdict),
            2 => Ok(Self::UsageError),
            3 => Ok(Self::Blocked),
            4 => Ok(Self::Timeout),
            5 => Ok(Self::Superseded),
            6 => Ok(Self::Unavailable),
            other => Err(ProtoError::InvalidExitCode(other)),
        }
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u8())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Ready,
    Green,
    Complete,
    Merged,
    Reviewed,
    Commented,
    LabelMatched,
    Deployed,
    EventMatched,
    BatchReady,
    CiFailed,
    ChangesRequested,
    Ejected,
    ClosedUnmerged,
    Conflicting,
    ThreadsOpen,
    PendingDeployment,
    Timeout,
    Superseded,
    Unavailable,
}

impl Verdict {
    #[must_use]
    pub const fn default_exit_code(self) -> ExitCode {
        match self {
            Self::Ready
            | Self::Green
            | Self::Complete
            | Self::Merged
            | Self::Reviewed
            | Self::Commented
            | Self::LabelMatched
            | Self::Deployed
            | Self::EventMatched
            | Self::BatchReady => ExitCode::Match,
            Self::CiFailed | Self::ChangesRequested | Self::Ejected | Self::ClosedUnmerged => {
                ExitCode::NegativeVerdict
            }
            Self::Conflicting | Self::ThreadsOpen | Self::PendingDeployment => ExitCode::Blocked,
            Self::Timeout => ExitCode::Timeout,
            Self::Superseded => ExitCode::Superseded,
            Self::Unavailable => ExitCode::Unavailable,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Green => "GREEN",
            Self::Complete => "COMPLETE",
            Self::Merged => "MERGED",
            Self::Reviewed => "REVIEWED",
            Self::Commented => "COMMENTED",
            Self::LabelMatched => "LABEL_MATCHED",
            Self::Deployed => "DEPLOYED",
            Self::EventMatched => "EVENT_MATCHED",
            Self::BatchReady => "BATCH_READY",
            Self::CiFailed => "CI_FAILED",
            Self::ChangesRequested => "CHANGES_REQUESTED",
            Self::Ejected => "EJECTED",
            Self::ClosedUnmerged => "CLOSED_UNMERGED",
            Self::Conflicting => "CONFLICTING",
            Self::ThreadsOpen => "THREADS_OPEN",
            Self::PendingDeployment => "PENDING_DEPLOYMENT",
            Self::Timeout => "TIMEOUT",
            Self::Superseded => "SUPERSEDED",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    #[must_use]
    pub const fn is_match(self) -> bool {
        self.default_exit_code().as_u8() == 0
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WfgEvent {
    pub seq: u64,
    pub delivery_id: String,
    pub repo: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub received_at: String,
    pub pr_numbers: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub actor_is_bot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerdictOutput {
    pub verdict: Verdict,
    pub exit_code: u8,
    pub repo: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub failing_checks: Vec<String>,
    pub pending_checks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_threads: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hint: Option<String>,
}

impl VerdictOutput {
    #[must_use]
    pub fn simple(
        verdict: Verdict,
        repo: impl Into<String>,
        target: impl Into<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            exit_code: verdict.default_exit_code().as_u8(),
            verdict,
            repo: repo.into(),
            target: target.into(),
            head_sha: None,
            cursor: None,
            failing_checks: Vec::new(),
            pending_checks: Vec::new(),
            unresolved_threads: None,
            reason,
            url: None,
            next_hint: None,
        }
    }

    #[must_use]
    pub fn summary_line(&self) -> String {
        let mut parts = vec![
            self.verdict.as_str().to_owned(),
            self.repo.clone(),
            self.target.clone(),
        ];
        if let Some(sha) = &self.head_sha {
            let short: String = sha.chars().take(7).collect();
            parts.push(format!("sha={short}"));
        }
        if let Some(cursor) = &self.cursor {
            parts.push(format!("cursor={cursor}"));
        }
        if !self.failing_checks.is_empty() {
            parts.push(format!("failing={}", self.failing_checks.join(",")));
        }
        if let Some(threads) = self.unresolved_threads
            && threads > 0
        {
            parts.push(format!("threads={threads}"));
        }
        if let Some(reason) = &self.reason
            && !reason.is_empty()
        {
            parts.push(format!("reason={reason}"));
        }
        if let Some(url) = &self.url {
            parts.push(url.clone());
        }
        parts.join(" ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrMode {
    #[default]
    Ready,
    Ci,
    Review,
    Comment,
    Label,
    Queue,
    Closed,
}

impl PrMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Ci => "ci",
            Self::Review => "review",
            Self::Comment => "comment",
            Self::Label => "label",
            Self::Queue => "queue",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IssueEventMode {
    #[default]
    Comment,
    Label,
    Closed,
    Assigned,
}

impl IssueEventMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Comment => "comment",
            Self::Label => "label",
            Self::Closed => "closed",
            Self::Assigned => "assigned",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CiUntil {
    #[default]
    Green,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "mode", rename_all = "snake_case")]
pub enum WaitTarget {
    Pr(PrMode),
    Run,
    Status,
    Issue(IssueEventMode),
    Release,
    Deploy,
    Event,
}

impl Default for WaitTarget {
    fn default() -> Self {
        Self::Pr(PrMode::Ready)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitSpec {
    pub target: WaitTarget,
    pub repo: String,
    pub pr_numbers: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    pub follow_head: bool,
    pub timeout_secs: u64,
    pub until: CiUntil,
    pub fail_fast: bool,
    pub ignore: Vec<String>,
    pub await_check: Vec<String>,
    pub allow_threads: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub exclude_author: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_key: Option<String>,
    pub cancel_grace_secs: u64,
}

impl Default for WaitSpec {
    fn default() -> Self {
        Self {
            target: WaitTarget::default(),
            repo: String::new(),
            pr_numbers: Vec::new(),
            head: None,
            follow_head: false,
            timeout_secs: 3600,
            until: CiUntil::Green,
            fail_fast: false,
            ignore: Vec::new(),
            await_check: Vec::new(),
            allow_threads: false,
            reviewer: None,
            marker: None,
            since: None,
            exclude_author: Vec::new(),
            added: Vec::new(),
            removed: Vec::new(),
            run_id: None,
            workflow: None,
            sha: None,
            branch: None,
            attempt: None,
            context: None,
            issue_number: None,
            tag: None,
            environment: None,
            event_key: None,
            cancel_grace_secs: 90,
        }
    }
}

impl WaitSpec {
    #[must_use]
    pub fn target_label(&self) -> String {
        match self.target {
            WaitTarget::Pr(mode) => {
                if self.pr_numbers.len() == 1 {
                    format!("pr#{}", self.pr_numbers[0])
                } else if self.pr_numbers.is_empty() {
                    format!("pr:{}", mode.as_str())
                } else {
                    let list: Vec<String> = self.pr_numbers.iter().map(u64::to_string).collect();
                    format!("prs#{}", list.join(","))
                }
            }
            WaitTarget::Run => {
                if let Some(run_id) = self.run_id {
                    format!("run#{run_id}")
                } else if let Some(wf) = &self.workflow {
                    format!("run:{wf}")
                } else {
                    "run".to_owned()
                }
            }
            WaitTarget::Status => {
                let ctx = self.context.as_deref().unwrap_or("*");
                let sha = self.sha.as_deref().unwrap_or("head");
                let short: String = sha.chars().take(7).collect();
                format!("status:{short}:{ctx}")
            }
            WaitTarget::Issue(mode) => match self.issue_number {
                Some(n) => format!("issue#{n}:{}", mode.as_str()),
                None => format!("issue:{}", mode.as_str()),
            },
            WaitTarget::Release => match &self.tag {
                Some(tag) => format!("release:{tag}"),
                None => "release".to_owned(),
            },
            WaitTarget::Deploy => match &self.environment {
                Some(env) => format!("deploy:{env}"),
                None => "deploy".to_owned(),
            },
            WaitTarget::Event => match &self.event_key {
                Some(k) => format!("event:{k}"),
                None => "event".to_owned(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchSpec {
    pub repo: String,
    pub prs: Vec<u64>,
    pub window_secs: u64,
    pub realtime: bool,
    pub settle_secs: u64,
    pub exit_on_batch: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<String>,
    pub urgent_on: Vec<String>,
    pub ignore_self: bool,
    pub ignore_bots: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_wakes_per_hour: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl Default for WatchSpec {
    fn default() -> Self {
        Self {
            repo: String::new(),
            prs: Vec::new(),
            window_secs: 300,
            realtime: false,
            settle_secs: 3,
            exit_on_batch: false,
            since: None,
            quiet_hours: None,
            urgent_on: Vec::new(),
            ignore_self: false,
            ignore_bots: false,
            max_wakes_per_hour: None,
            timeout_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestBatch {
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub next_cursor: String,
    pub window_start: String,
    pub window_end: String,
    pub summary: String,
    pub event_count: usize,
    pub events: Vec<WfgEvent>,
    pub urgent: bool,
    pub suppressed_count: u64,
}

impl DigestBatch {
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "BATCH_READY {} events={} cursor={} nextCursor={} urgent={} {}",
            self.repo,
            self.event_count,
            self.cursor.as_deref().unwrap_or("none"),
            self.next_cursor,
            self.urgent,
            self.summary
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "spec", rename_all = "camelCase")]
pub enum SubscriptionSpec {
    Wait(Box<WaitSpec>),
    Watch(Box<WatchSpec>),
}

impl SubscriptionSpec {
    #[must_use]
    pub fn repo(&self) -> &str {
        match self {
            Self::Wait(w) => &w.repo,
            Self::Watch(w) => &w.repo,
        }
    }

    #[must_use]
    pub fn since(&self) -> Option<&str> {
        match self {
            Self::Wait(w) => w.since.as_deref(),
            Self::Watch(w) => w.since.as_deref(),
        }
    }

    #[must_use]
    pub fn timeout_secs(&self) -> Option<u64> {
        match self {
            Self::Wait(w) => Some(w.timeout_secs),
            Self::Watch(w) => w.timeout_secs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MuxRequest {
    Ping,
    Status,
    Subscribe {
        subscription: SubscriptionSpec,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MuxResponse {
    Pong {
        pid: u32,
        uptime_secs: u64,
    },
    Status {
        pid: u32,
        uptime_secs: u64,
        active_waiters: usize,
        primary_connected: bool,
        rotation_count: u64,
        reconnect_count: u64,
        socket_path: String,
    },
    Verdict(Box<VerdictOutput>),
    Digest(Box<DigestBatch>),
    Error {
        code: u8,
        message: String,
    },
    ShuttingDown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterestEntry {
    pub waiter_id: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub subscription: SubscriptionSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum GatewayClientFrame {
    SyncInterests { interests: Vec<InterestEntry> },
    Heartbeat { client_time_ms: u64 },
    Ack { delivery_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum GatewayServerFrame {
    Event {
        event: Box<WfgEvent>,
    },
    Verdict {
        #[serde(skip_serializing_if = "Option::is_none")]
        waiter_id: Option<String>,
        verdict: Box<VerdictOutput>,
    },
    Digest {
        #[serde(skip_serializing_if = "Option::is_none")]
        waiter_id: Option<String>,
        batch: Box<DigestBatch>,
    },
    HeartbeatAck {
        server_time_ms: u64,
    },
    Pong,
    Rotate {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        close_code: Option<u16>,
    },
    Error {
        #[serde(skip_serializing_if = "Option::is_none")]
        waiter_id: Option<String>,
        code: u8,
        message: String,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    #[serde(default = "default_device_interval")]
    pub interval: u64,
}

impl fmt::Debug for DeviceCodeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCodeResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

const fn default_device_interval() -> u64 {
    5
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTokenResponse {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

impl fmt::Debug for DeviceTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokenResponse")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .field("interval", &self.interval)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthExchangeRequest {
    pub github_access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl fmt::Debug for AuthExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthExchangeRequest")
            .field("github_access_token", &"[REDACTED]")
            .field("label", &self.label)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthExchangeResponse {
    pub api_key: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub login: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub gateway_url: Option<String>,
}

impl fmt::Debug for AuthExchangeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthExchangeResponse")
            .field("api_key", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .field("login", &self.login)
            .field("expires_at", &self.expires_at)
            .field("gateway_url", &self.gateway_url)
            .finish()
    }
}

/// Encode a value as a bounded newline-delimited JSON frame.
pub fn encode_ipc_frame<T: Serialize>(value: &T, max_bytes: usize) -> Result<Vec<u8>, ProtoError> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|e| ProtoError::InvalidFrame(e.to_string()))?;
    if bytes.len() + 1 > max_bytes {
        return Err(ProtoError::FrameTooLarge { max_bytes });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// Write a bounded newline-delimited JSON frame and flush the writer.
pub fn write_ipc_frame<T: Serialize, W: Write>(
    writer: &mut W,
    value: &T,
    max_bytes: usize,
) -> Result<(), ProtoError> {
    let frame = encode_ipc_frame(value, max_bytes)?;
    writer
        .write_all(&frame)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    writer.flush().map_err(|e| ProtoError::Io(e.to_string()))
}

/// Read one bounded newline-delimited JSON frame without risking unbounded allocation.
///
/// Returns `Ok(None)` on clean EOF before any bytes are read.
pub fn read_ipc_frame<T: DeserializeOwned, R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, ProtoError> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes.saturating_add(1)) as u64);
    let read = limited
        .read_until(b'\n', &mut buf)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(ProtoError::FrameTooLarge { max_bytes });
    }
    if buf.ends_with(b"\n") {
        buf.pop();
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    if buf.is_empty() {
        return Ok(None);
    }
    let parsed =
        serde_json::from_slice(&buf).map_err(|e| ProtoError::InvalidFrame(e.to_string()))?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn serializes_verdict_matching_typescript_wire_contract() {
        let out = VerdictOutput {
            verdict: Verdict::Ready,
            exit_code: ExitCode::Match.as_u8(),
            repo: "owner/repo".to_owned(),
            target: "pr#42".to_owned(),
            head_sha: Some("deadbeef".to_owned()),
            cursor: Some("seq_1".to_owned()),
            failing_checks: Vec::new(),
            pending_checks: Vec::new(),
            unresolved_threads: Some(0),
            reason: None,
            url: Some("https://github.com/owner/repo/pull/42".to_owned()),
            next_hint: None,
        };
        let encoded = serde_json::to_value(&out).expect("serialize VerdictOutput");
        assert_eq!(encoded["verdict"], "READY");
        assert_eq!(encoded["exitCode"], 0);
        assert_eq!(encoded["headSha"], "deadbeef");
        assert_eq!(encoded["cursor"], "seq_1");
        assert_eq!(encoded["failingChecks"], serde_json::json!([]));
        assert_eq!(encoded["pendingChecks"], serde_json::json!([]));
        assert_eq!(encoded["unresolvedThreads"], 0);
        assert!(encoded.get("reason").is_none());
    }

    #[test]
    fn all_twenty_verdicts_roundtrip_and_map_exit_codes() {
        let cases = [
            (Verdict::Ready, "READY", 0),
            (Verdict::Green, "GREEN", 0),
            (Verdict::Complete, "COMPLETE", 0),
            (Verdict::Merged, "MERGED", 0),
            (Verdict::Reviewed, "REVIEWED", 0),
            (Verdict::Commented, "COMMENTED", 0),
            (Verdict::LabelMatched, "LABEL_MATCHED", 0),
            (Verdict::Deployed, "DEPLOYED", 0),
            (Verdict::EventMatched, "EVENT_MATCHED", 0),
            (Verdict::BatchReady, "BATCH_READY", 0),
            (Verdict::CiFailed, "CI_FAILED", 1),
            (Verdict::ChangesRequested, "CHANGES_REQUESTED", 1),
            (Verdict::Ejected, "EJECTED", 1),
            (Verdict::ClosedUnmerged, "CLOSED_UNMERGED", 1),
            (Verdict::Conflicting, "CONFLICTING", 3),
            (Verdict::ThreadsOpen, "THREADS_OPEN", 3),
            (Verdict::PendingDeployment, "PENDING_DEPLOYMENT", 3),
            (Verdict::Timeout, "TIMEOUT", 4),
            (Verdict::Superseded, "SUPERSEDED", 5),
            (Verdict::Unavailable, "UNAVAILABLE", 6),
        ];
        for (verdict, wire, expected_code) in cases {
            let v = serde_json::to_value(verdict).expect("serialize verdict");
            assert_eq!(v, serde_json::Value::String(wire.to_owned()));
            let back: Verdict = serde_json::from_value(v).expect("deserialize verdict");
            assert_eq!(back, verdict);
            assert_eq!(back.default_exit_code().as_u8(), expected_code);
            assert_eq!(
                ExitCode::try_from(expected_code).expect("valid"),
                back.default_exit_code()
            );
        }
        assert!(ExitCode::try_from(7).is_err());
    }

    #[test]
    fn serializes_wfg_event_matching_typescript_wire_contract() {
        let evt = WfgEvent {
            seq: 7,
            delivery_id: "deliv-1".to_owned(),
            repo: "octo/hello-world".to_owned(),
            event: "check_run".to_owned(),
            action: Some("completed".to_owned()),
            received_at: "2026-12-26T00:00:00Z".to_owned(),
            pr_numbers: vec![42],
            head_sha: Some("abc123".to_owned()),
            run_id: Some(99),
            run_attempt: Some(1),
            actor: Some("octocat".to_owned()),
            actor_is_bot: false,
            state: Some("completed".to_owned()),
            conclusion: Some("success".to_owned()),
            context: Some("ci/build".to_owned()),
            label: None,
            marker: None,
            url: Some("https://github.com/octo/hello-world/actions/runs/99".to_owned()),
        };
        let encoded = serde_json::to_value(&evt).expect("serialize WfgEvent");
        assert_eq!(encoded["deliveryId"], "deliv-1");
        assert_eq!(encoded["receivedAt"], "2026-12-26T00:00:00Z");
        assert_eq!(encoded["prNumbers"], serde_json::json!([42]));
        assert_eq!(encoded["actorIsBot"], false);
        assert_eq!(encoded["runId"], 99);
        assert_eq!(encoded["runAttempt"], 1);
    }

    #[test]
    fn ipc_frame_roundtrip_and_size_limit() {
        let req = MuxRequest::Ping;
        let encoded = encode_ipc_frame(&req, MAX_IPC_FRAME_BYTES).expect("encode");
        let mut cursor = Cursor::new(encoded);
        let decoded: Option<MuxRequest> =
            read_ipc_frame(&mut cursor, MAX_IPC_FRAME_BYTES).expect("decode");
        assert_eq!(decoded, Some(MuxRequest::Ping));

        let oversized = vec![b'x'; 256];
        let mut cur = Cursor::new(oversized);
        let err =
            read_ipc_frame::<MuxRequest, _>(&mut cur, 64).expect_err("should reject oversized");
        assert!(matches!(err, ProtoError::FrameTooLarge { max_bytes: 64 }));
    }

    #[test]
    fn handles_multibyte_utf8_sha_without_panicking_and_redacts_debug() {
        let mut out = VerdictOutput::simple(Verdict::Ready, "owner/repo", "pr#1", None);
        out.head_sha = Some("éééééééé".to_owned());
        let line = out.summary_line();
        assert!(line.contains("sha=ééééééé"));

        let spec = WaitSpec {
            target: WaitTarget::Status,
            sha: Some("αβγδεζηθ".to_owned()),
            context: Some("ci".to_owned()),
            ..WaitSpec::default()
        };
        assert_eq!(spec.target_label(), "status:αβγδεζη:ci");

        let ex_req = AuthExchangeRequest {
            github_access_token: "ghu_super_secret".to_owned(),
            label: Some("cli".to_owned()),
        };
        assert!(!format!("{ex_req:?}").contains("ghu_super_secret"));
        let ex_resp = AuthExchangeResponse {
            api_key: "wfg_super_secret".to_owned(),
            key_id: Some("k1".to_owned()),
            login: Some("octocat".to_owned()),
            expires_at: None,
            gateway_url: None,
        };
        assert!(!format!("{ex_resp:?}").contains("wfg_super_secret"));
    }
}
