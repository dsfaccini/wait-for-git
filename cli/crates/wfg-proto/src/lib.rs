use std::fmt;
use std::io::{BufRead, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod detached;
pub mod eval;
pub mod expr;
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
            Self::InvalidDuration(s) => {
                if s.starts_with('\'') || s.contains("invalid duration") {
                    write!(f, "invalid duration {s}")
                } else {
                    write!(f, "invalid duration: {s}")
                }
            }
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
    Quiet,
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
    Blocked,
    UsageError,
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
            | Self::Quiet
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
            Self::UsageError => ExitCode::UsageError,
            Self::Conflicting | Self::ThreadsOpen | Self::PendingDeployment | Self::Blocked => {
                ExitCode::Blocked
            }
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
            Self::Quiet => "QUIET",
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
            Self::Blocked => "BLOCKED",
            Self::UsageError => "USAGE_ERROR",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureHintKind {
    CheckRun,
    WorkflowRun,
    CommitStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureHint {
    pub name: String,
    pub kind: FailureHintKind,
    pub conclusion: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_command: Option<String>,
}

impl FailureHint {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty() {
            return Err(ProtoError::InvalidFrame(
                "failureHint name must be non-empty".to_owned(),
            ));
        }
        if self.conclusion.trim().is_empty() {
            return Err(ProtoError::InvalidFrame(
                "failureHint conclusion must be non-empty".to_owned(),
            ));
        }
        if self.run_id == Some(0) {
            return Err(ProtoError::InvalidFrame(
                "failureHint runId must be > 0".to_owned(),
            ));
        }
        if self.run_attempt == Some(0) {
            return Err(ProtoError::InvalidFrame(
                "failureHint runAttempt must be > 0".to_owned(),
            ));
        }
        if self.check_run_id == Some(0) {
            return Err(ProtoError::InvalidFrame(
                "failureHint checkRunId must be > 0".to_owned(),
            ));
        }
        if let Some(app_slug) = &self.app_slug
            && app_slug.trim().is_empty()
        {
            return Err(ProtoError::InvalidFrame(
                "failureHint appSlug must be non-empty".to_owned(),
            ));
        }
        if let Some(url) = &self.url
            && !is_safe_http_url(url)
        {
            return Err(ProtoError::InvalidFrame(format!(
                "invalid failureHint url '{url}'"
            )));
        }
        if let Some(log_command) = &self.log_command
            && log_command.trim().is_empty()
        {
            return Err(ProtoError::InvalidFrame(
                "failureHint logCommand must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionReceiptKind {
    LabelAdd,
    RequestReview,
    Enqueue,
    Wake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionReceiptStatus {
    Confirmed,
    Reused,
    DryRun,
    Uncertain,
    Superseded,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionReceipt {
    pub stage_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub kind: ActionReceiptKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    pub head_sha: String,
    pub intent_key: String,
    pub status: ActionReceiptStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_action_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ActionReceipt {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.pr_number == Some(0) {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt prNumber must be > 0".to_owned(),
            ));
        }
        if let Some(arg) = &self.arg
            && (arg.is_empty() || arg.len() > 128)
        {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt arg must be 1..=128 characters".to_owned(),
            ));
        }
        if self.head_sha.is_empty() || self.head_sha.len() > 128 {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt headSha must be 1..=128 characters".to_owned(),
            ));
        }
        if self.intent_key.is_empty() || self.intent_key.len() > 128 {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt intentKey must be 1..=128 characters".to_owned(),
            ));
        }
        if let Some(cursor) = &self.pre_action_cursor
            && (cursor.is_empty() || cursor.len() > 64)
        {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt preActionCursor must be 1..=64 characters".to_owned(),
            ));
        }
        if let Some(detail) = &self.detail
            && (detail.is_empty() || detail.len() > 512)
        {
            return Err(ProtoError::InvalidFrame(
                "actionReceipt detail must be 1..=512 characters".to_owned(),
            ));
        }
        Ok(())
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_hints: Vec<FailureHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decided_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clauses: Vec<expr::ClauseResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_receipts: Vec<ActionReceipt>,
}

impl WfgEvent {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.delivery_id.trim().is_empty() {
            return Err(ProtoError::InvalidFrame("empty deliveryId".to_owned()));
        }
        parse::validate_repo_slug(&self.repo)?;
        if self.event.trim().is_empty() {
            return Err(ProtoError::InvalidFrame("empty event".to_owned()));
        }
        if !is_basic_rfc3339(&self.received_at) {
            return Err(ProtoError::InvalidFrame(format!(
                "invalid receivedAt timestamp '{}'",
                self.received_at
            )));
        }
        if let Some(url) = &self.url
            && !is_safe_http_url(url)
        {
            return Err(ProtoError::InvalidFrame(format!("invalid url '{url}'")));
        }
        Ok(())
    }
}

fn is_basic_rfc3339(raw: &str) -> bool {
    let Some((date, time)) = raw.split_once('T') else {
        return false;
    };
    let date_parts: Vec<&str> = date.split('-').collect();
    if date_parts.len() != 3
        || date_parts[0].len() != 4
        || date_parts[1].len() != 2
        || date_parts[2].len() != 2
        || !date_parts
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    time.ends_with('Z') || time.contains('+') || time.contains('-')
}

fn is_safe_http_url(raw: &str) -> bool {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return false;
    }
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    !(authority.is_empty() || authority.contains('@'))
}

impl VerdictOutput {
    pub fn validate(&self) -> Result<(), ProtoError> {
        let _ = ExitCode::try_from(self.exit_code)?;
        if let Some(url) = &self.url
            && !is_safe_http_url(url)
        {
            return Err(ProtoError::InvalidFrame(format!("invalid url '{url}'")));
        }
        for hint in &self.failure_hints {
            hint.validate()?;
        }
        if self.action_receipts.len() > 16 {
            return Err(ProtoError::InvalidFrame(
                "actionReceipts may contain at most 16 entries".to_owned(),
            ));
        }
        for receipt in &self.action_receipts {
            receipt.validate()?;
        }
        Ok(())
    }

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
            failure_hints: Vec::new(),
            decided_by: Vec::new(),
            clauses: Vec::new(),
            action_receipts: Vec::new(),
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
        if !self.decided_by.is_empty() {
            parts.push(format!("decidedBy={}", self.decided_by.join(",")));
        }
        if !self.action_receipts.is_empty() {
            let items: Vec<String> = self
                .action_receipts
                .iter()
                .map(|r| {
                    let kind = match r.kind {
                        ActionReceiptKind::LabelAdd => "label_add",
                        ActionReceiptKind::RequestReview => "request_review",
                        ActionReceiptKind::Enqueue => "enqueue",
                        ActionReceiptKind::Wake => "wake",
                    };
                    let status = match r.status {
                        ActionReceiptStatus::Confirmed => "confirmed",
                        ActionReceiptStatus::Reused => "reused",
                        ActionReceiptStatus::DryRun => "dry_run",
                        ActionReceiptStatus::Uncertain => "uncertain",
                        ActionReceiptStatus::Superseded => "superseded",
                        ActionReceiptStatus::Blocked => "blocked",
                    };
                    format!("{kind}:{status}")
                })
                .collect();
            parts.push(format!("actions={}", items.join(",")));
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietStream {
    Review,
    Comments,
    Checks,
    All,
}

impl QuietStream {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Comments => "comments",
            Self::Checks => "checks",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuietReq {
    pub stream: QuietStream,
    pub seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrMode {
    #[default]
    Ready,
    Ci,
    Quiet,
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
            Self::Quiet => "quiet",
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
    Composite,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet: Vec<QuietReq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite: Option<Box<expr::CompositeTarget>>,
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
            quiet: Vec::new(),
            composite: None,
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
            WaitTarget::Composite => self
                .composite
                .as_ref()
                .and_then(|c| c.label.clone())
                .unwrap_or_else(|| "composite".to_owned()),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_self_login: Option<String>,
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
            ignore_self_login: None,
            ignore_bots: false,
            max_wakes_per_hour: None,
            timeout_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckDigestEntry {
    pub key: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    pub seq: u64,
    pub transitions: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChecksSummary {
    pub passed_count: u64,
    pub failed_checks: Vec<String>,
    pub pending_count: u64,
    pub neutral_count: u64,
    pub cancelled_count: u64,
    pub checks: Vec<CheckDigestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommentDigestEntry {
    pub key: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub seq: u64,
    pub edit_count: u64,
    pub transitions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestBatch {
    pub repo: String,
    pub window_start_cursor: String,
    pub window_end_cursor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_head_sha: Option<String>,
    #[serde(default)]
    pub superseded_shas: Vec<String>,
    pub urgent: bool,
    #[serde(default)]
    pub urgent_triggers: Vec<String>,
    #[serde(default)]
    pub morning_digest: bool,
    #[serde(default)]
    pub dropped_count: u64,
    #[serde(default)]
    pub checks_summary: ChecksSummary,
    #[serde(default)]
    pub comment_summaries: Vec<CommentDigestEntry>,
    pub events: Vec<WfgEvent>,
}

impl DigestBatch {
    #[must_use]
    pub fn next_cursor(&self) -> &str {
        &self.window_end_cursor
    }

    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "BATCH_READY {} events={} cursor={} nextCursor={} urgent={} dropped={}",
            self.repo,
            self.events.len(),
            self.window_start_cursor,
            self.window_end_cursor,
            self.urgent,
            self.dropped_count
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireWaitTarget {
    #[serde(rename_all = "camelCase")]
    PrReady {
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pr_numbers: Option<Vec<u64>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_draft: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        require_mergeable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_threads: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        follow_head: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fail_fast: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        startup_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cancel_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ignore: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        await_check: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quiet: Option<Vec<QuietReq>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    PrCi {
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pr_numbers: Option<Vec<u64>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        follow_head: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fail_fast: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        startup_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cancel_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ignore: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        await_check: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quiet: Option<Vec<QuietReq>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    PrQuiet {
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pr_numbers: Option<Vec<u64>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        follow_head: Option<bool>,
        quiet: Vec<QuietReq>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    PrReview {
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        require_approval: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    PrComment {
        pr_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    PrLabel {
        pr_number: u64,
        label: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        labels: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    PrQueue { pr_number: u64 },
    #[serde(rename_all = "camelCase")]
    PrClosed { pr_number: u64 },
    #[serde(rename_all = "camelCase")]
    Run {
        #[serde(skip_serializing_if = "Option::is_none")]
        run_id: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        run_attempt: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        workflow_id: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        workflow_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        startup_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cancel_grace_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ignore: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        await_check: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    Status {
        #[serde(rename = "ref")]
        git_ref: String,
        context: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Issue {
        issue_number: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        labels: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label_mode: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        assignee: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Release {
        #[serde(skip_serializing_if = "Option::is_none")]
        tag_pattern: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        include_prerelease: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        include_draft: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Deploy {
        #[serde(skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Event {
        event_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exclude_author: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        marker: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Composite {
        version: u8,
        expr: expr::CompositeExpr,
        #[serde(skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        follow_head: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        default_pr_number: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
}

impl WireWaitTarget {
    pub fn validate(&self) -> Result<(), ProtoError> {
        let check_pos = |n: u64, label: &str| {
            if n == 0 {
                Err(ProtoError::InvalidFrame(format!("{label} must be > 0")))
            } else {
                Ok(())
            }
        };
        let check_non_empty = |s: &str, label: &str| {
            if s.trim().is_empty() {
                Err(ProtoError::InvalidFrame(format!(
                    "{label} must be non-empty"
                )))
            } else {
                Ok(())
            }
        };
        let check_quiet = |reqs: &[QuietReq]| -> Result<(), ProtoError> {
            if reqs.is_empty() || reqs.len() > 4 {
                return Err(ProtoError::InvalidFrame(
                    "quiet must contain 1..=4 entries".to_owned(),
                ));
            }
            for req in reqs {
                if !(parse::MIN_QUIET_SECS..=parse::MAX_QUIET_SECS).contains(&req.seconds) {
                    return Err(ProtoError::InvalidFrame(
                        "quiet seconds must be in 1..=86400".to_owned(),
                    ));
                }
            }
            Ok(())
        };
        match self {
            Self::PrReady {
                pr_number,
                pr_numbers,
                quiet,
                ..
            }
            | Self::PrCi {
                pr_number,
                pr_numbers,
                quiet,
                ..
            } => {
                check_pos(*pr_number, "prNumber")?;
                if let Some(nums) = pr_numbers {
                    for n in nums {
                        check_pos(*n, "prNumbers")?;
                    }
                }
                if let Some(reqs) = quiet {
                    check_quiet(reqs)?;
                }
                Ok(())
            }
            Self::PrQuiet {
                pr_number,
                pr_numbers,
                quiet,
                ..
            } => {
                check_pos(*pr_number, "prNumber")?;
                if let Some(nums) = pr_numbers {
                    for n in nums {
                        check_pos(*n, "prNumbers")?;
                    }
                }
                check_quiet(quiet)
            }
            Self::PrReview { pr_number, .. }
            | Self::PrComment { pr_number, .. }
            | Self::PrQueue { pr_number }
            | Self::PrClosed { pr_number } => check_pos(*pr_number, "prNumber"),
            Self::PrLabel {
                pr_number, label, ..
            } => {
                check_pos(*pr_number, "prNumber")?;
                check_non_empty(label, "label")
            }
            Self::Run {
                run_id,
                run_attempt,
                workflow_id,
                ..
            } => {
                if let Some(id) = run_id {
                    check_pos(*id, "runId")?;
                }
                if let Some(attempt) = run_attempt {
                    check_pos(*attempt, "runAttempt")?;
                }
                if let Some(id) = workflow_id {
                    check_pos(*id, "workflowId")?;
                }
                Ok(())
            }
            Self::Status {
                git_ref, context, ..
            } => {
                check_non_empty(git_ref, "ref")?;
                check_non_empty(context, "context")
            }
            Self::Issue { issue_number, .. } => check_pos(*issue_number, "issueNumber"),
            Self::Release { .. } => Ok(()),
            Self::Deploy {
                environment,
                pr_number,
                ..
            } => {
                if let Some(env) = environment {
                    check_non_empty(env, "environment")?;
                }
                if let Some(n) = pr_number {
                    check_pos(*n, "prNumber")?;
                }
                Ok(())
            }
            Self::Event {
                event_type,
                pr_number,
                ..
            } => {
                check_non_empty(event_type, "eventType")?;
                if let Some(n) = pr_number {
                    check_pos(*n, "prNumber")?;
                }
                Ok(())
            }
            Self::Composite {
                version,
                expr,
                head_sha,
                default_pr_number,
                label,
                ..
            } => {
                if *version != 1 {
                    return Err(ProtoError::InvalidFrame(format!(
                        "unsupported composite version {version} (expected 1)"
                    )));
                }
                if let Some(n) = default_pr_number {
                    check_pos(*n, "defaultPrNumber")?;
                }
                if let Some(sha) = head_sha
                    && (sha.is_empty() || sha.len() > 128)
                {
                    return Err(ProtoError::InvalidFrame(
                        "composite headSha must be 1..=128 characters".to_owned(),
                    ));
                }
                if let Some(lbl) = label
                    && (lbl.is_empty() || lbl.len() > 256)
                {
                    return Err(ProtoError::InvalidFrame(
                        "composite label must be 1..=256 characters".to_owned(),
                    ));
                }
                expr::validate_composite_expr(expr)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireInterest {
    pub id: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_numbers: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_ids: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub mode: String,
    pub window: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<String>,
    #[serde(default)]
    pub urgent_on: Vec<String>,
    pub urgent_bypass_quiet_hours: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore_self: Option<String>,
    pub ignore_bots: bool,
    #[serde(default)]
    pub ignore_bot_patterns: Vec<String>,
    pub max_wakes_per_hour: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_target: Option<WireWaitTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerErrorCode(pub u8);

impl ServerErrorCode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for ServerErrorCode {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl Serialize for ServerErrorCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u8(self.0)
    }
}

impl<'de> Deserialize<'de> for ServerErrorCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = ServerErrorCode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a numeric exit code or string gateway error code")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let byte = u8::try_from(value).unwrap_or(ExitCode::Unavailable.as_u8());
                Ok(ServerErrorCode(byte))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if let Ok(parsed) = value.parse::<u8>() {
                    return Ok(ServerErrorCode(parsed));
                }
                let mapped = match value {
                    "invalid_frame"
                    | "invalid_json"
                    | "invalid_quiet_hours"
                    | "frame_too_large"
                    | "interest_limit_exceeded"
                    | "missing_attachment" => ExitCode::UsageError.as_u8(),
                    "repo_forbidden" | "unauthorized" | "forbidden" | "revoked" => {
                        ExitCode::Unavailable.as_u8()
                    }
                    _ => ExitCode::Unavailable.as_u8(),
                };
                Ok(ServerErrorCode(mapped))
            }
        }
        deserializer.deserialize_any(Visitor)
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
    #[serde(rename_all = "camelCase")]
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
#[serde(tag = "type")]
pub enum GatewayClientFrame {
    #[serde(rename = "interest.sync")]
    SyncInterests { interests: Vec<WireInterest> },
    #[serde(rename = "interest.add")]
    AddInterests { interests: Vec<WireInterest> },
    #[serde(rename = "interest.remove", rename_all = "camelCase")]
    RemoveInterests { interest_ids: Vec<String> },
    #[serde(rename = "heartbeat", rename_all = "camelCase")]
    Heartbeat { client_time_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum GatewayServerFrame {
    #[serde(rename = "armed", rename_all = "camelCase")]
    Armed {
        socket_id: String,
        interest_ids: Vec<String>,
        latest_cursor: String,
        rotate_after_ms: u64,
        max_age_ms: u64,
        gap_detected: bool,
    },
    #[serde(rename = "event", rename_all = "camelCase")]
    Event {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interest_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suppressed_count: Option<u64>,
        event: Box<WfgEvent>,
    },
    #[serde(rename = "verdict", rename_all = "camelCase")]
    Verdict {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, alias = "waiterId", skip_serializing_if = "Option::is_none")]
        interest_id: Option<String>,
        verdict: Box<VerdictOutput>,
    },
    #[serde(rename = "digest", rename_all = "camelCase")]
    Digest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, alias = "waiterId", skip_serializing_if = "Option::is_none")]
        interest_id: Option<String>,
        #[serde(alias = "batch")]
        digest: Box<DigestBatch>,
    },
    #[serde(rename = "heartbeatAck", rename_all = "camelCase")]
    HeartbeatAck { server_time_ms: u64 },
    #[serde(rename = "pong")]
    Pong,
    #[serde(rename = "rotate", rename_all = "camelCase")]
    Rotate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        close_code: Option<u16>,
    },
    #[serde(rename = "error", rename_all = "camelCase")]
    Error {
        #[serde(default, alias = "waiterId", skip_serializing_if = "Option::is_none")]
        interest_id: Option<String>,
        code: ServerErrorCode,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthExchangeKeyMeta {
    pub id: String,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<u64>,
    #[serde(default)]
    pub owner_login: Option<String>,
    #[serde(default)]
    pub allowed_installations: Vec<u64>,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthExchangeResponse {
    #[serde(alias = "apiKey")]
    pub token: String,
    #[serde(default)]
    pub key: Option<AuthExchangeKeyMeta>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub login: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub gateway_url: Option<String>,
}

impl AuthExchangeResponse {
    #[must_use]
    pub fn effective_key_id(&self) -> Option<String> {
        self.key_id
            .clone()
            .or_else(|| self.key.as_ref().map(|meta| meta.id.clone()))
    }

    #[must_use]
    pub fn effective_login(&self) -> Option<String> {
        self.login
            .clone()
            .or_else(|| self.key.as_ref().and_then(|meta| meta.owner_login.clone()))
    }
}

impl fmt::Debug for AuthExchangeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthExchangeResponse")
            .field("token", &"[REDACTED]")
            .field("key_id", &self.effective_key_id())
            .field("login", &self.effective_login())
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
            failure_hints: Vec::new(),
            decided_by: Vec::new(),
            clauses: Vec::new(),
            action_receipts: Vec::new(),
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
    fn all_twenty_one_verdicts_roundtrip_and_map_exit_codes() {
        let cases = [
            (Verdict::Ready, "READY", 0),
            (Verdict::Green, "GREEN", 0),
            (Verdict::Complete, "COMPLETE", 0),
            (Verdict::Quiet, "QUIET", 0),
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
            (Verdict::UsageError, "USAGE_ERROR", 2),
            (Verdict::Conflicting, "CONFLICTING", 3),
            (Verdict::ThreadsOpen, "THREADS_OPEN", 3),
            (Verdict::PendingDeployment, "PENDING_DEPLOYMENT", 3),
            (Verdict::Blocked, "BLOCKED", 3),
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
            token: "wfg_super_secret".to_owned(),
            key: None,
            key_id: Some("k1".to_owned()),
            login: Some("octocat".to_owned()),
            expires_at: None,
            gateway_url: None,
        };
        assert!(!format!("{ex_resp:?}").contains("wfg_super_secret"));

        // Verify Gateway HTTP 201 shape parses cleanly alongside legacy apiKey alias.
        let gateway_json = serde_json::json!({
            "token": "wfg_gateway_token",
            "key": {
                "id": "mk_abc",
                "prefix": "wfg_gatewa",
                "label": "wfg-octocat",
                "ownerUserId": 7,
                "ownerLogin": "octocat",
                "allowedInstallations": [101],
                "allowedRepos": ["acme/app"],
                "createdAt": "2026-12-26T00:00:00.000Z"
            }
        });
        let parsed_gw: AuthExchangeResponse =
            serde_json::from_value(gateway_json).expect("parse gateway exchange response");
        assert_eq!(parsed_gw.token, "wfg_gateway_token");
        assert_eq!(parsed_gw.effective_key_id().as_deref(), Some("mk_abc"));
        assert_eq!(parsed_gw.effective_login().as_deref(), Some("octocat"));

        let legacy_json = serde_json::json!({ "apiKey": "wfg_legacy_token" });
        let parsed_legacy: AuthExchangeResponse =
            serde_json::from_value(legacy_json).expect("parse legacy apiKey alias");
        assert_eq!(parsed_legacy.token, "wfg_legacy_token");
    }

    #[test]
    fn shared_protocol_vectors_roundtrip_and_reject_invalid() {
        #[derive(Deserialize)]
        struct VectorEntry {
            name: String,
            payload: serde_json::Value,
        }
        #[derive(Deserialize)]
        struct VectorFile {
            valid: Vec<VectorEntry>,
            invalid: Vec<VectorEntry>,
        }

        let vectors_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../protocol/vectors");

        let verdict_file: VectorFile = serde_json::from_str(
            &std::fs::read_to_string(vectors_dir.join("verdict-output.vectors.json"))
                .expect("read verdict vectors"),
        )
        .expect("parse verdict vector file");
        for entry in verdict_file.valid {
            let parsed: VerdictOutput = serde_json::from_value(entry.payload).unwrap_or_else(|e| {
                panic!("valid verdict vector '{}' failed decode: {e}", entry.name)
            });
            parsed
                .validate()
                .unwrap_or_else(|e| panic!("valid verdict '{}' failed validate: {e}", entry.name));
            let encoded = serde_json::to_value(&parsed).expect("re-encode verdict");
            let back: VerdictOutput = serde_json::from_value(encoded).expect("re-decode verdict");
            assert_eq!(back, parsed, "verdict vector '{}'", entry.name);
        }
        for entry in verdict_file.invalid {
            let ok = serde_json::from_value::<VerdictOutput>(entry.payload)
                .ok()
                .is_some_and(|v| v.validate().is_ok());
            assert!(!ok, "invalid verdict vector '{}' must fail", entry.name);
        }

        let event_file: VectorFile = serde_json::from_str(
            &std::fs::read_to_string(vectors_dir.join("wfg-event.vectors.json"))
                .expect("read event vectors"),
        )
        .expect("parse event vector file");
        for entry in event_file.valid {
            let parsed: WfgEvent = serde_json::from_value(entry.payload).unwrap_or_else(|e| {
                panic!("valid event vector '{}' failed decode: {e}", entry.name)
            });
            parsed
                .validate()
                .unwrap_or_else(|e| panic!("valid event '{}' failed validate: {e}", entry.name));
            let encoded = serde_json::to_value(&parsed).expect("re-encode event");
            let back: WfgEvent = serde_json::from_value(encoded).expect("re-decode event");
            assert_eq!(back, parsed, "event vector '{}'", entry.name);
        }
        for entry in event_file.invalid {
            let ok = serde_json::from_value::<WfgEvent>(entry.payload)
                .ok()
                .is_some_and(|v| v.validate().is_ok());
            assert!(!ok, "invalid event vector '{}' must fail", entry.name);
        }

        let target_file: VectorFile = serde_json::from_str(
            &std::fs::read_to_string(vectors_dir.join("wait-target.vectors.json"))
                .expect("read target vectors"),
        )
        .expect("parse target vector file");
        for entry in target_file.valid {
            let parsed: WireWaitTarget =
                serde_json::from_value(entry.payload).unwrap_or_else(|e| {
                    panic!("valid target vector '{}' failed decode: {e}", entry.name)
                });
            parsed
                .validate()
                .unwrap_or_else(|e| panic!("valid target '{}' failed validate: {e}", entry.name));
            let encoded = serde_json::to_value(&parsed).expect("re-encode target");
            let back: WireWaitTarget = serde_json::from_value(encoded).expect("re-decode target");
            assert_eq!(back, parsed, "target vector '{}'", entry.name);
        }
        for entry in target_file.invalid {
            let ok = serde_json::from_value::<WireWaitTarget>(entry.payload)
                .ok()
                .is_some_and(|v| v.validate().is_ok());
            assert!(!ok, "invalid target vector '{}' must fail", entry.name);
        }
    }

    #[test]
    fn server_error_code_accepts_numeric_and_string_wire_codes() {
        let num: ServerErrorCode = serde_json::from_value(serde_json::json!(6)).expect("num");
        assert_eq!(num.as_u8(), 6);
        let forbidden: ServerErrorCode =
            serde_json::from_value(serde_json::json!("repo_forbidden")).expect("forbidden");
        assert_eq!(forbidden.as_u8(), 6);
        let invalid: ServerErrorCode =
            serde_json::from_value(serde_json::json!("invalid_frame")).expect("invalid");
        assert_eq!(invalid.as_u8(), 2);
        let encoded = serde_json::to_value(forbidden).expect("serialize");
        assert_eq!(encoded, serde_json::json!(6));
    }

    #[test]
    fn gateway_event_frame_suppressed_count_roundtrip() {
        let evt = WfgEvent {
            seq: 1,
            delivery_id: "d-1".to_owned(),
            repo: "owner/repo".to_owned(),
            event: "check_run".to_owned(),
            action: Some("completed".to_owned()),
            received_at: "2026-12-26T00:00:00Z".to_owned(),
            pr_numbers: vec![42],
            head_sha: Some("abc123".to_owned()),
            run_id: Some(1),
            run_attempt: Some(1),
            actor: Some("octocat".to_owned()),
            actor_is_bot: false,
            state: Some("completed".to_owned()),
            conclusion: Some("success".to_owned()),
            context: Some("ci/build".to_owned()),
            label: None,
            marker: None,
            url: None,
        };

        let none_frame = GatewayServerFrame::Event {
            cursor: Some("seq_1".to_owned()),
            interest_id: Some("w1".to_owned()),
            suppressed_count: None,
            event: Box::new(evt.clone()),
        };
        let none_wire = serde_json::to_value(&none_frame).expect("serialize None frame");
        assert!(none_wire.get("suppressedCount").is_none());
        let none_decoded: GatewayServerFrame =
            serde_json::from_value(none_wire).expect("deserialize None frame");
        assert_eq!(none_decoded, none_frame);

        let some_frame = GatewayServerFrame::Event {
            cursor: Some("seq_1".to_owned()),
            interest_id: Some("w1".to_owned()),
            suppressed_count: Some(3),
            event: Box::new(evt),
        };
        let some_wire = serde_json::to_value(&some_frame).expect("serialize Some frame");
        assert_eq!(some_wire["suppressedCount"], 3);
        let some_decoded: GatewayServerFrame =
            serde_json::from_value(some_wire).expect("deserialize Some frame");
        assert_eq!(some_decoded, some_frame);
    }
}
