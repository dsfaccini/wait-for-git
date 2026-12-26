use serde::{Deserialize, Serialize};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[cfg(test)]
mod tests {
    use super::*;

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
            url: None,
            next_hint: None,
        };
        let encoded = serde_json::to_value(&out).expect("serialize VerdictOutput");
        assert_eq!(encoded["verdict"], "READY");
        assert_eq!(encoded["exitCode"], 0);
        assert_eq!(encoded["headSha"], "deadbeef");
    }
}
