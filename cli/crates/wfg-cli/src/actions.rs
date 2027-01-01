use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wfg_mux::{MuxError, acquire_file_lock, read_secure_file_0600, write_file_atomic_0600};
use wfg_proto::expr::{CompositeExpr, CompositeTarget, validate_composite_target};
use wfg_proto::parse::{parse_cursor, validate_repo_slug};
use wfg_proto::{ActionReceipt, ActionReceiptStatus, Verdict, VerdictOutput, WaitSpec, WaitTarget};

use crate::commands_registry::{CommandScope, ExpandedPlan, LocalAction, PlanStage, sha256_hex};
use crate::config::{HostPaths, check_path_chain_not_symlink};

const TRUST_STORE_VERSION: u32 = 1;
const INTENT_JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedRepoEntry {
    pub repo_root: String,
    pub repo: String,
    pub wfg_yaml_sha256: String,
    pub trusted_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustStore {
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<TrustedRepoEntry>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            version: TRUST_STORE_VERSION,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TrustCheckStatus {
    Trusted,
    UntrustedMissing,
    UntrustedDigestChanged { expected: String, actual: String },
}

impl TrustCheckStatus {
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::UntrustedMissing => "untrusted_missing",
            Self::UntrustedDigestChanged { .. } => "untrusted_digest_changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Attempting,
    Confirmed,
    Uncertain,
    StaleAfterSend,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentRecord {
    pub intent_key: String,
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: String,
    pub stage_index: usize,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_arg: Option<String>,
    pub plan_digest: String,
    pub status: IntentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_action_cursor: Option<String>,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentJournal {
    pub version: u32,
    #[serde(default)]
    pub records: Vec<IntentRecord>,
}

impl Default for IntentJournal {
    fn default() -> Self {
        Self {
            version: INTENT_JOURNAL_VERSION,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrStateSnapshot {
    pub head_sha: Option<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePrState {
    pub state: String,
    pub head_sha: String,
    pub node_id: String,
}

pub trait WaitAndStateBackend {
    fn fetch_pr_state(&self, repo: &str, pr: u64) -> Result<Option<PrStateSnapshot>, String>;
    fn run_wait(&self, spec: WaitSpec, since: Option<String>) -> VerdictOutput;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhMutationError {
    HeadMismatch(String),
    Other(String),
}

impl GhMutationError {
    fn message(&self) -> &str {
        match self {
            Self::HeadMismatch(m) | Self::Other(m) => m.as_str(),
        }
    }
}

pub trait GhExecutor {
    fn resolve_head_sha(&self, repo: &str, pr: u64) -> Result<String, String>;
    fn verify_live_pr(&self, repo: &str, pr: u64) -> Result<LivePrState, String>;
    fn label_add(&self, repo: &str, pr: u64, label: &str) -> Result<String, GhMutationError>;
    fn request_review(
        &self,
        repo: &str,
        pr: u64,
        reviewer: &str,
    ) -> Result<String, GhMutationError>;
    fn enqueue(&self, node_id: &str, expected_head_oid: &str) -> Result<String, GhMutationError>;
}

#[derive(Debug, Clone)]
pub struct GhCommandRunner {
    gh_bin: PathBuf,
}

impl Default for GhCommandRunner {
    fn default() -> Self {
        Self {
            gh_bin: PathBuf::from("gh"),
        }
    }
}

impl GhCommandRunner {
    #[cfg(test)]
    #[must_use]
    pub fn with_binary(path: PathBuf) -> Self {
        Self { gh_bin: path }
    }

    fn run_gh(&self, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let mut cmd = StdCommand::new(&self.gh_bin);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn {} {}: {e}",
                self.gh_bin.display(),
                args.first().copied().unwrap_or("")
            )
        })?;
        if let Some(payload) = stdin_bytes {
            let Some(mut stdin) = child.stdin.take() else {
                return Err("failed to open stdin pipe to gh".to_owned());
            };
            if let Err(e) = stdin.write_all(payload) {
                let _ = child.wait();
                return Err(format!("failed to write request body to gh: {e}"));
            }
            drop(stdin);
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for gh: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let code = output
                .status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string());
            let combined = match (stderr.is_empty(), stdout.is_empty()) {
                (true, true) => String::new(),
                (false, true) => stderr,
                (true, false) => stdout,
                (false, false) => format!("{stderr} | stdout: {stdout}"),
            };
            return Err(if combined.is_empty() {
                format!("gh exited with status {code}")
            } else {
                format!(
                    "gh exited with status {code}: {}",
                    truncate_detail(&combined)
                )
            });
        }
        Ok(output.stdout)
    }
}

fn is_head_oid_mismatch(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("expectedheadoid")
        || lower.contains("head oid")
        || lower.contains("does not match")
        || lower.contains("out of date")
        || lower.contains("expected head")
}

impl GhExecutor for GhCommandRunner {
    fn resolve_head_sha(&self, repo: &str, pr: u64) -> Result<String, String> {
        let slug = validate_repo_slug(repo).map_err(|e| e.to_string())?;
        let pr_str = pr.to_string();
        let stdout = self.run_gh(
            &[
                "pr",
                "view",
                &pr_str,
                "--repo",
                &slug,
                "--json",
                "headRefOid",
            ],
            None,
        )?;
        let val: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|e| format!("invalid JSON from gh pr view: {e}"))?;
        let sha = val
            .get("headRefOid")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "gh pr view response missing headRefOid".to_owned())?;
        Ok(sha.to_owned())
    }

    fn verify_live_pr(&self, repo: &str, pr: u64) -> Result<LivePrState, String> {
        let slug = validate_repo_slug(repo).map_err(|e| e.to_string())?;
        let endpoint = format!("repos/{slug}/pulls/{pr}");
        let stdout = self.run_gh(&["api", &endpoint], None)?;
        let val: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|e| format!("invalid JSON from gh api {endpoint}: {e}"))?;
        let state = val
            .get("state")
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase())
            .ok_or_else(|| format!("gh api {endpoint} missing state"))?;
        let head_sha = val
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("gh api {endpoint} missing head.sha"))?
            .to_owned();
        let node_id = val
            .get("node_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_owned();
        Ok(LivePrState {
            state,
            head_sha,
            node_id,
        })
    }

    fn label_add(&self, repo: &str, pr: u64, label: &str) -> Result<String, GhMutationError> {
        let slug = validate_repo_slug(repo).map_err(|e| GhMutationError::Other(e.to_string()))?;
        let endpoint = format!("repos/{slug}/issues/{pr}/labels");
        let body = serde_json::json!({ "labels": [label] });
        let bytes = serde_json::to_vec(&body)
            .map_err(|e| GhMutationError::Other(format!("serialize label body: {e}")))?;
        let _ = self
            .run_gh(
                &["api", "--method", "POST", &endpoint, "--input", "-"],
                Some(&bytes),
            )
            .map_err(GhMutationError::Other)?;
        Ok(truncate_detail(&format!("added label {label}")))
    }

    fn request_review(
        &self,
        repo: &str,
        pr: u64,
        reviewer: &str,
    ) -> Result<String, GhMutationError> {
        let slug = validate_repo_slug(repo).map_err(|e| GhMutationError::Other(e.to_string()))?;
        let endpoint = format!("repos/{slug}/pulls/{pr}/requested_reviewers");
        let body = if let Some((_, team)) = reviewer.split_once('/') {
            serde_json::json!({ "team_reviewers": [team] })
        } else {
            serde_json::json!({ "reviewers": [reviewer] })
        };
        let bytes = serde_json::to_vec(&body)
            .map_err(|e| GhMutationError::Other(format!("serialize reviewer body: {e}")))?;
        let _ = self
            .run_gh(
                &["api", "--method", "POST", &endpoint, "--input", "-"],
                Some(&bytes),
            )
            .map_err(GhMutationError::Other)?;
        Ok(truncate_detail(&format!(
            "requested review from {reviewer}"
        )))
    }

    fn enqueue(&self, node_id: &str, expected_head_oid: &str) -> Result<String, GhMutationError> {
        if node_id.trim().is_empty() {
            return Err(GhMutationError::Other(
                "cannot enqueue PR: missing GraphQL node_id".to_owned(),
            ));
        }
        let query = "query=mutation($pullRequestId: ID!, $expectedHeadOid: GitObjectID!) { enqueuePullRequest(input: { pullRequestId: $pullRequestId, expectedHeadOid: $expectedHeadOid }) { mergeQueueEntry { id position state } } }";
        let pr_id_arg = format!("pullRequestId={node_id}");
        let oid_arg = format!("expectedHeadOid={expected_head_oid}");
        let stdout = self
            .run_gh(
                &[
                    "api", "graphql", "-f", query, "-f", &pr_id_arg, "-f", &oid_arg,
                ],
                None,
            )
            .map_err(|err| {
                if is_head_oid_mismatch(&err) {
                    GhMutationError::HeadMismatch(err)
                } else {
                    GhMutationError::Other(err)
                }
            })?;
        let val: serde_json::Value = serde_json::from_slice(&stdout).map_err(|e| {
            GhMutationError::Other(format!("invalid JSON from gh api graphql: {e}"))
        })?;
        if let Some(errs) = val.get("errors").and_then(|e| e.as_array())
            && !errs.is_empty()
        {
            let msg = errs
                .first()
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .unwrap_or("GraphQL enqueuePullRequest failed");
            let truncated = truncate_detail(msg);
            if is_head_oid_mismatch(&truncated) {
                return Err(GhMutationError::HeadMismatch(truncated));
            }
            return Err(GhMutationError::Other(truncated));
        }
        let entry = val
            .get("data")
            .and_then(|d| d.get("enqueuePullRequest"))
            .and_then(|e| e.get("mergeQueueEntry"));
        let pos = entry
            .and_then(|e| e.get("position"))
            .and_then(|v| v.as_u64());
        let state = entry
            .and_then(|e| e.get("state"))
            .and_then(|v| v.as_str())
            .unwrap_or("QUEUED");
        Ok(match pos {
            Some(p) => truncate_detail(&format!("enqueued (state={state}, position={p})")),
            None => truncate_detail(&format!("enqueued (state={state})")),
        })
    }
}

fn truncate_detail(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "ok".to_owned();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() + ch.len_utf8() > 500 {
            break;
        }
        out.push(ch);
    }
    if out.len() < trimmed.len() {
        out.push_str("...");
    }
    out
}

#[must_use]
pub fn rfc3339_now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_rfc3339(secs)
}

fn format_unix_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[must_use]
pub fn compute_intent_key(
    repo: &str,
    pr_number: u64,
    head_sha: &str,
    stage_index: usize,
    action_kind: &str,
    action_arg: Option<&str>,
    plan_digest: &str,
) -> String {
    let canonical = format!(
        "{repo}\0{pr_number}\0{head_sha}\0{stage_index}\0{action_kind}\0{}\0{plan_digest}",
        action_arg.unwrap_or("")
    );
    sha256_hex(canonical.as_bytes())
}

#[must_use]
pub fn max_cursor(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => match (parse_cursor(&x), parse_cursor(&y)) {
            (Ok(nx), Ok(ny)) => Some(format!("seq_{}", nx.max(ny))),
            (Ok(nx), Err(_)) => Some(format!("seq_{nx}")),
            (Err(_), Ok(ny)) => Some(format!("seq_{ny}")),
            (Err(_), Err(_)) => Some(y),
        },
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn canonical_root_string(repo_root: &Path) -> String {
    fs::canonicalize(repo_root)
        .unwrap_or_else(|_| repo_root.to_path_buf())
        .display()
        .to_string()
}

pub fn load_trust_store(paths: &HostPaths) -> Result<TrustStore, String> {
    let exists = check_path_chain_not_symlink(&paths.xdg_config_dir, &paths.trusted_repos_path)
        .map_err(|e| e.to_string())?;
    if !exists {
        return Ok(TrustStore::default());
    }
    let raw = read_secure_file_0600(&paths.trusted_repos_path).map_err(|e| e.to_string())?;
    let store: TrustStore = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "invalid trust store {}: {e}",
            paths.trusted_repos_path.display()
        )
    })?;
    if store.version != TRUST_STORE_VERSION {
        return Err(format!(
            "unsupported trust store version {} at {}",
            store.version,
            paths.trusted_repos_path.display()
        ));
    }
    Ok(store)
}

pub fn save_trust_store(paths: &HostPaths, store: &TrustStore) -> Result<(), String> {
    let _ = check_path_chain_not_symlink(&paths.xdg_config_dir, &paths.trusted_repos_path)
        .map_err(|e| e.to_string())?;
    let bytes =
        serde_json::to_vec_pretty(store).map_err(|e| format!("serialize trust store: {e}"))?;
    write_file_atomic_0600(&paths.trusted_repos_path, &bytes).map_err(|e: MuxError| e.to_string())
}

pub fn trust_repo(
    paths: &HostPaths,
    repo_root: &Path,
    repo: &str,
    yaml_sha256: &str,
) -> Result<TrustedRepoEntry, String> {
    let lock_path = paths.config_dir.join("trusted-repos.json.lock");
    let _lock =
        acquire_file_lock(&lock_path).map_err(|e| format!("failed to lock trust store: {e}"))?;
    let root_str = canonical_root_string(repo_root);
    let mut store = load_trust_store(paths)?;
    let entry = TrustedRepoEntry {
        repo_root: root_str.clone(),
        repo: repo.to_owned(),
        wfg_yaml_sha256: yaml_sha256.to_owned(),
        trusted_at: rfc3339_now_utc(),
    };
    if let Some(existing) = store
        .entries
        .iter_mut()
        .find(|e| e.repo_root == root_str && e.repo == repo)
    {
        *existing = entry.clone();
    } else {
        store.entries.push(entry.clone());
    }
    save_trust_store(paths, &store)?;
    Ok(entry)
}

pub fn revoke_repo_trust(paths: &HostPaths, repo_root: &Path, repo: &str) -> Result<bool, String> {
    let lock_path = paths.config_dir.join("trusted-repos.json.lock");
    let _lock =
        acquire_file_lock(&lock_path).map_err(|e| format!("failed to lock trust store: {e}"))?;
    let root_str = canonical_root_string(repo_root);
    let mut store = load_trust_store(paths)?;
    let before = store.entries.len();
    store
        .entries
        .retain(|e| !(e.repo_root == root_str && e.repo == repo));
    let removed = store.entries.len() < before;
    if removed {
        save_trust_store(paths, &store)?;
    }
    Ok(removed)
}

pub fn check_repo_trust(
    paths: &HostPaths,
    repo_root: &Path,
    repo: &str,
    yaml_sha256: &str,
) -> Result<TrustCheckStatus, String> {
    let store = load_trust_store(paths)?;
    let root_str = canonical_root_string(repo_root);
    Ok(
        match store
            .entries
            .iter()
            .find(|e| e.repo_root == root_str && e.repo == repo)
        {
            None => TrustCheckStatus::UntrustedMissing,
            Some(entry) if entry.wfg_yaml_sha256 == yaml_sha256 => TrustCheckStatus::Trusted,
            Some(entry) => TrustCheckStatus::UntrustedDigestChanged {
                expected: entry.wfg_yaml_sha256.clone(),
                actual: yaml_sha256.to_owned(),
            },
        },
    )
}

fn load_intent_journal_locked(paths: &HostPaths) -> Result<IntentJournal, String> {
    let exists = check_path_chain_not_symlink(&paths.xdg_state_dir, &paths.intents_path)
        .map_err(|e| e.to_string())?;
    if !exists {
        return Ok(IntentJournal::default());
    }
    let raw = read_secure_file_0600(&paths.intents_path).map_err(|e| e.to_string())?;
    let journal: IntentJournal = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "invalid intent journal {}: {e}",
            paths.intents_path.display()
        )
    })?;
    if journal.version != INTENT_JOURNAL_VERSION {
        return Err(format!(
            "unsupported intent journal version {} at {}",
            journal.version,
            paths.intents_path.display()
        ));
    }
    Ok(journal)
}

fn save_intent_journal_locked(paths: &HostPaths, journal: &IntentJournal) -> Result<(), String> {
    let _ = check_path_chain_not_symlink(&paths.xdg_state_dir, &paths.intents_path)
        .map_err(|e| e.to_string())?;
    let bytes =
        serde_json::to_vec_pretty(journal).map_err(|e| format!("serialize intent journal: {e}"))?;
    write_file_atomic_0600(&paths.intents_path, &bytes).map_err(|e: MuxError| e.to_string())
}

fn upsert_intent(journal: &mut IntentJournal, record: IntentRecord) {
    if let Some(existing) = journal
        .records
        .iter_mut()
        .find(|r| r.intent_key == record.intent_key)
    {
        *existing = record;
    } else {
        journal.records.push(record);
    }
}

#[derive(Clone)]
pub struct ExecutionOptions<'a> {
    pub repo: String,
    pub repo_root: Option<&'a Path>,
    pub repo_yaml_sha256: Option<&'a str>,
    pub head: Option<String>,
    pub follow_head: bool,
    pub initial_since: Option<String>,
    pub timeout_secs: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DryRunPreview {
    pub verdict: Verdict,
    pub exit_code: u8,
    pub repo: String,
    pub target: String,
    pub plan_digest: String,
    pub has_mutations: bool,
    pub uses_repo_scope: bool,
    pub trust_state: String,
    pub required_permissions: Vec<&'static str>,
    pub referenced_commands: Vec<(String, CommandScope)>,
    pub stages: Vec<PlanStage>,
    pub action_receipts: Vec<ActionReceipt>,
}

impl DryRunPreview {
    #[must_use]
    pub fn summary_line(&self) -> String {
        let mut parts = vec![
            "DRY_RUN".to_owned(),
            self.repo.clone(),
            self.target.clone(),
            format!("stages={}", self.stages.len()),
            format!("mutations={}", self.has_mutations),
            format!("trust={}", self.trust_state),
        ];
        if !self.required_permissions.is_empty() {
            parts.push(format!("perms={}", self.required_permissions.join(",")));
        }
        parts.push(format!(
            "digest={}",
            &self.plan_digest[..12.min(self.plan_digest.len())]
        ));
        parts.join(" ")
    }
}

pub fn build_dry_run_preview(
    paths: &HostPaths,
    plan: &ExpandedPlan,
    opts: &ExecutionOptions<'_>,
    target_label: &str,
) -> DryRunPreview {
    let trust_state = if plan.uses_repo_scope {
        match (opts.repo_root, opts.repo_yaml_sha256) {
            (Some(root), Some(sha)) => match check_repo_trust(paths, root, &opts.repo, sha) {
                Ok(status) => status.as_label().to_owned(),
                Err(_) => "trust_store_error".to_owned(),
            },
            _ => "untrusted_missing".to_owned(),
        }
    } else {
        "not_required".to_owned()
    };

    let head_placeholder = opts.head.as_deref().unwrap_or("<unpinned>");
    let mut receipts = Vec::new();
    for stage in &plan.stages {
        if let PlanStage::Action {
            stage_index,
            pr_number,
            action,
        } = stage
        {
            let intent_key = compute_intent_key(
                &opts.repo,
                pr_number.unwrap_or(0),
                head_placeholder,
                *stage_index,
                action.kind_str(),
                action.arg_str(),
                &plan.plan_digest,
            );
            receipts.push(ActionReceipt {
                stage_index: *stage_index,
                pr_number: *pr_number,
                kind: action.receipt_kind(),
                arg: action.arg_str().map(str::to_owned),
                head_sha: head_placeholder.to_owned(),
                intent_key,
                status: ActionReceiptStatus::DryRun,
                pre_action_cursor: None,
                detail: Some(if action.is_mutation() {
                    format!(
                        "preview: {} (requires {})",
                        action.kind_str(),
                        action.required_permission().unwrap_or("none")
                    )
                } else {
                    "preview: wake (no mutation)".to_owned()
                }),
            });
        }
    }

    DryRunPreview {
        verdict: Verdict::Ready,
        exit_code: 0,
        repo: opts.repo.clone(),
        target: target_label.to_owned(),
        plan_digest: plan.plan_digest.clone(),
        has_mutations: plan.has_mutations,
        uses_repo_scope: plan.uses_repo_scope,
        trust_state,
        required_permissions: plan.required_permissions(),
        referenced_commands: plan.referenced_commands.clone(),
        stages: plan.stages.clone(),
        action_receipts: receipts,
    }
}

fn blocked_untrusted(repo: &str, target: &str, detail: Option<String>) -> VerdictOutput {
    let mut out = VerdictOutput::simple(
        Verdict::Blocked,
        repo,
        target,
        Some(match detail {
            Some(d) => format!("REPO_COMMANDS_UNTRUSTED ({d})"),
            None => "REPO_COMMANDS_UNTRUSTED".to_owned(),
        }),
    );
    out.next_hint =
        Some("inspect .wfg.yaml and run `wfg trust`, or preview with --dry-run".to_owned());
    out
}

fn uncertain_outcome(
    repo: &str,
    target: &str,
    head_sha: Option<String>,
    intent_key: &str,
    receipts: Vec<ActionReceipt>,
) -> VerdictOutput {
    let mut out = VerdictOutput::simple(
        Verdict::Unavailable,
        repo,
        target,
        Some(format!("ACTION_OUTCOME_UNCERTAIN (intentKey={intent_key})")),
    );
    out.head_sha = head_sha;
    out.action_receipts = receipts;
    out.next_hint =
        Some("verify the pull request on GitHub before clearing or re-running".to_owned());
    out
}

fn inject_leaf_heads(node: &mut CompositeExpr, pinned_heads: &BTreeMap<u64, String>) {
    match node {
        CompositeExpr::Leaf {
            pr_number,
            head_sha,
            ..
        } => {
            if let Some(sha) = pinned_heads.get(pr_number) {
                *head_sha = Some(sha.clone());
            }
        }
        CompositeExpr::AllOf { children }
        | CompositeExpr::Either { children }
        | CompositeExpr::Sequence { stages: children } => {
            for child in children {
                inject_leaf_heads(child, pinned_heads);
            }
        }
        CompositeExpr::Negate { child }
        | CompositeExpr::HoldFor { child, .. }
        | CompositeExpr::Deadline { child, .. } => {
            inject_leaf_heads(child, pinned_heads);
        }
    }
}

fn make_wait_spec(
    opts: &ExecutionOptions<'_>,
    target_label: &str,
    mut expr: CompositeExpr,
    pr_numbers: Vec<u64>,
    pinned_heads: &BTreeMap<u64, String>,
    since: Option<String>,
) -> Result<WaitSpec, String> {
    inject_leaf_heads(&mut expr, pinned_heads);
    let wait_head = if pr_numbers.len() == 1 {
        pinned_heads.get(&pr_numbers[0]).cloned()
    } else {
        None
    };
    let since_seq = match &since {
        Some(raw) => Some(parse_cursor(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    let composite = CompositeTarget {
        version: 1,
        expr,
        head_sha: wait_head.clone(),
        follow_head: if opts.follow_head { Some(true) } else { None },
        default_pr_number: if pr_numbers.len() == 1 {
            Some(pr_numbers[0])
        } else {
            None
        },
        since_seq,
        label: Some(target_label.to_owned()),
    };
    validate_composite_target(&composite).map_err(|e| e.to_string())?;
    Ok(WaitSpec {
        target: WaitTarget::Composite,
        repo: opts.repo.clone(),
        pr_numbers,
        head: wait_head,
        follow_head: opts.follow_head,
        timeout_secs: opts.timeout_secs,
        since,
        composite: Some(Box::new(composite)),
        ..WaitSpec::default()
    })
}

fn persist_intent_outcome(
    paths: &HostPaths,
    lock_path: &Path,
    record: IntentRecord,
    detail: &mut Option<String>,
) {
    match acquire_file_lock(lock_path) {
        Ok(_lock) => match load_intent_journal_locked(paths) {
            Ok(mut journal) => {
                upsert_intent(&mut journal, record);
                if let Err(err) = save_intent_journal_locked(paths, &journal) {
                    let warn = format!("warning: failed to persist intent outcome: {err}");
                    eprintln!("{warn}");
                    let merged = match detail.take() {
                        Some(d) => truncate_detail(&format!("{d}; {warn}")),
                        None => truncate_detail(&warn),
                    };
                    *detail = Some(merged);
                }
            }
            Err(err) => {
                let warn = format!("warning: failed to reload intent journal: {err}");
                eprintln!("{warn}");
                let merged = match detail.take() {
                    Some(d) => truncate_detail(&format!("{d}; {warn}")),
                    None => truncate_detail(&warn),
                };
                *detail = Some(merged);
            }
        },
        Err(err) => {
            let warn = format!("warning: failed to lock intent journal: {err}");
            eprintln!("{warn}");
            let merged = match detail.take() {
                Some(d) => truncate_detail(&format!("{d}; {warn}")),
                None => truncate_detail(&warn),
            };
            *detail = Some(merged);
        }
    }
}

pub fn execute_plan(
    paths: &HostPaths,
    plan: &ExpandedPlan,
    opts: &ExecutionOptions<'_>,
    target_label: &str,
    backend: &dyn WaitAndStateBackend,
    gh: &dyn GhExecutor,
) -> VerdictOutput {
    if opts.dry_run {
        let preview = build_dry_run_preview(paths, plan, opts, target_label);
        let mut out = VerdictOutput::simple(
            Verdict::Ready,
            &preview.repo,
            &preview.target,
            Some("DRY_RUN".to_owned()),
        );
        out.head_sha = opts.head.clone();
        out.action_receipts = preview.action_receipts;
        return out;
    }

    // Repo-trust gating for ANY mutating plan that references `.wfg.yaml`.
    if plan.has_mutations && plan.uses_repo_scope {
        let Some(root) = opts.repo_root else {
            return blocked_untrusted(
                &opts.repo,
                target_label,
                Some("missing repo root for .wfg.yaml trust check".to_owned()),
            );
        };
        let Some(yaml_sha) = opts.repo_yaml_sha256 else {
            return blocked_untrusted(
                &opts.repo,
                target_label,
                Some("missing .wfg.yaml digest".to_owned()),
            );
        };
        match check_repo_trust(paths, root, &opts.repo, yaml_sha) {
            Ok(TrustCheckStatus::Trusted) => {}
            Ok(TrustCheckStatus::UntrustedMissing) => {
                return blocked_untrusted(&opts.repo, target_label, None);
            }
            Ok(TrustCheckStatus::UntrustedDigestChanged { .. }) => {
                return blocked_untrusted(
                    &opts.repo,
                    target_label,
                    Some("digest changed".to_owned()),
                );
            }
            Err(err) => {
                return blocked_untrusted(&opts.repo, target_label, Some(err));
            }
        }
    }

    // Reject ambiguous --head on multi-PR plans.
    if opts.head.is_some() && plan.referenced_prs.len() > 1 {
        return VerdictOutput::simple(
            Verdict::UsageError,
            &opts.repo,
            target_label,
            Some(
                "--head is ambiguous on multi-PR plans; pin a single PR or omit --head for automatic per-PR pinning"
                    .to_owned(),
            ),
        );
    }

    // Per-PR head pinning & --follow-head prohibition on mutating plans.
    let mut pinned_heads: BTreeMap<u64, String> = BTreeMap::new();
    if plan.has_mutations {
        if opts.follow_head {
            return VerdictOutput::simple(
                Verdict::UsageError,
                &opts.repo,
                target_label,
                Some("--follow-head cannot be combined with mutating actions".to_owned()),
            );
        }
        if let Some(sha) = &opts.head {
            if sha.trim().is_empty() {
                return VerdictOutput::simple(
                    Verdict::UsageError,
                    &opts.repo,
                    target_label,
                    Some("--head must not be empty".to_owned()),
                );
            }
            let Some(&single_pr) = plan.referenced_prs.first() else {
                return VerdictOutput::simple(
                    Verdict::UsageError,
                    &opts.repo,
                    target_label,
                    Some("mutating plan requires a target PR number".to_owned()),
                );
            };
            pinned_heads.insert(single_pr, sha.trim().to_owned());
        } else {
            let mut action_prs = Vec::new();
            for stage in &plan.stages {
                if let PlanStage::Action {
                    pr_number: Some(pr),
                    action,
                    ..
                } = stage
                    && action.is_mutation()
                    && !action_prs.contains(pr)
                {
                    action_prs.push(*pr);
                }
            }
            if action_prs.is_empty() {
                return VerdictOutput::simple(
                    Verdict::UsageError,
                    &opts.repo,
                    target_label,
                    Some("mutating plan requires a target PR number".to_owned()),
                );
            }
            for pr in action_prs {
                let from_state = backend
                    .fetch_pr_state(&opts.repo, pr)
                    .ok()
                    .flatten()
                    .and_then(|s| s.head_sha);
                let sha = match from_state {
                    Some(s) => s,
                    None => match gh.resolve_head_sha(&opts.repo, pr) {
                        Ok(s) => s,
                        Err(err) => {
                            return VerdictOutput::simple(
                                Verdict::Unavailable,
                                &opts.repo,
                                target_label,
                                Some(format!("failed to pin head SHA for PR #{pr}: {err}")),
                            );
                        }
                    },
                };
                pinned_heads.insert(pr, sha);
            }
        }
    } else if let Some(sha) = &opts.head {
        if sha.trim().is_empty() {
            return VerdictOutput::simple(
                Verdict::UsageError,
                &opts.repo,
                target_label,
                Some("--head must not be empty".to_owned()),
            );
        }
        if let Some(&single_pr) = plan.referenced_prs.first() {
            pinned_heads.insert(single_pr, sha.trim().to_owned());
        }
    }

    let single_pinned_head = if pinned_heads.len() == 1 {
        pinned_heads.values().next().cloned()
    } else {
        None
    };

    let mut last_wait_cursor = opts.initial_since.clone();
    let mut next_wait_since = opts.initial_since.clone();
    let mut action_anchor_since: Option<String> = None;
    let mut receipts: Vec<ActionReceipt> = Vec::new();
    let mut last_verdict: Option<VerdictOutput> = None;

    for (idx, stage) in plan.stages.iter().enumerate() {
        match stage {
            PlanStage::Wait {
                pr_numbers, expr, ..
            } => {
                let wait_since = action_anchor_since
                    .take()
                    .or_else(|| next_wait_since.clone());
                let spec = match make_wait_spec(
                    opts,
                    target_label,
                    expr.clone(),
                    pr_numbers.clone(),
                    &pinned_heads,
                    wait_since.clone(),
                ) {
                    Ok(s) => s,
                    Err(msg) => {
                        let mut out = VerdictOutput::simple(
                            Verdict::UsageError,
                            &opts.repo,
                            target_label,
                            Some(msg),
                        );
                        out.head_sha = single_pinned_head;
                        out.action_receipts = receipts;
                        return out;
                    }
                };
                let mut verdict = backend.run_wait(spec, wait_since);
                if verdict.cursor.is_some() {
                    last_wait_cursor = max_cursor(last_wait_cursor, verdict.cursor.clone());
                    next_wait_since = last_wait_cursor.clone();
                }
                if verdict.exit_code != 0 {
                    verdict.action_receipts = receipts;
                    return verdict;
                }
                last_verdict = Some(verdict);
            }
            PlanStage::Action {
                stage_index,
                pr_number,
                action,
            } => {
                if !action.is_mutation() {
                    let head_sha = pr_number
                        .and_then(|pr| pinned_heads.get(&pr).cloned())
                        .or_else(|| single_pinned_head.clone())
                        .unwrap_or_else(|| "unpinned".to_owned());
                    let intent_key = compute_intent_key(
                        &opts.repo,
                        pr_number.unwrap_or(0),
                        &head_sha,
                        *stage_index,
                        action.kind_str(),
                        action.arg_str(),
                        &plan.plan_digest,
                    );
                    receipts.push(ActionReceipt {
                        stage_index: *stage_index,
                        pr_number: *pr_number,
                        kind: action.receipt_kind(),
                        arg: None,
                        head_sha,
                        intent_key,
                        status: ActionReceiptStatus::Confirmed,
                        pre_action_cursor: last_wait_cursor.clone(),
                        detail: Some("wake".to_owned()),
                    });
                    // `wake` is strictly terminal.
                    break;
                }

                let Some(pr_num) = *pr_number else {
                    let mut out = VerdictOutput::simple(
                        Verdict::UsageError,
                        &opts.repo,
                        target_label,
                        Some(format!(
                            "action '{}' requires a PR number",
                            action.kind_str()
                        )),
                    );
                    out.action_receipts = receipts;
                    return out;
                };
                let head_sha = match pinned_heads.get(&pr_num) {
                    Some(sha) => sha.clone(),
                    None => {
                        let mut out = VerdictOutput::simple(
                            Verdict::Unavailable,
                            &opts.repo,
                            target_label,
                            Some(format!("missing pinned head SHA for PR #{pr_num}")),
                        );
                        out.action_receipts = receipts;
                        return out;
                    }
                };
                let intent_key = compute_intent_key(
                    &opts.repo,
                    pr_num,
                    &head_sha,
                    *stage_index,
                    action.kind_str(),
                    action.arg_str(),
                    &plan.plan_digest,
                );
                let has_subsequent_wait = plan.stages[idx + 1..]
                    .iter()
                    .any(|s| matches!(s, PlanStage::Wait { .. }));
                let lock_path = paths.state_dir.join("intents.json.lock");

                // 1. Lock -> check existing intent -> unlock before network I/O.
                let existing_before = {
                    let _lock = match acquire_file_lock(&lock_path) {
                        Ok(g) => g,
                        Err(err) => {
                            let mut out = VerdictOutput::simple(
                                Verdict::Unavailable,
                                &opts.repo,
                                target_label,
                                Some(format!("failed to lock intent journal: {err}")),
                            );
                            out.head_sha = Some(head_sha);
                            out.action_receipts = receipts;
                            return out;
                        }
                    };
                    let journal = match load_intent_journal_locked(paths) {
                        Ok(j) => j,
                        Err(err) => {
                            let mut out = VerdictOutput::simple(
                                Verdict::Unavailable,
                                &opts.repo,
                                target_label,
                                Some(err),
                            );
                            out.head_sha = Some(head_sha);
                            out.action_receipts = receipts;
                            return out;
                        }
                    };
                    journal
                        .records
                        .iter()
                        .find(|r| r.intent_key == intent_key)
                        .cloned()
                };

                if let Some(existing) = existing_before {
                    match existing.status {
                        IntentStatus::Confirmed => {
                            if has_subsequent_wait
                                && action_anchor_since.is_none()
                                && existing.pre_action_cursor.is_some()
                            {
                                action_anchor_since = existing.pre_action_cursor.clone();
                            }
                            receipts.push(ActionReceipt {
                                stage_index: *stage_index,
                                pr_number: Some(pr_num),
                                kind: action.receipt_kind(),
                                arg: action.arg_str().map(str::to_owned),
                                head_sha,
                                intent_key,
                                status: ActionReceiptStatus::Reused,
                                pre_action_cursor: existing.pre_action_cursor,
                                detail: existing.detail,
                            });
                            continue;
                        }
                        IntentStatus::Attempting
                        | IntentStatus::Uncertain
                        | IntentStatus::StaleAfterSend => {
                            receipts.push(ActionReceipt {
                                stage_index: *stage_index,
                                pr_number: Some(pr_num),
                                kind: action.receipt_kind(),
                                arg: action.arg_str().map(str::to_owned),
                                head_sha: head_sha.clone(),
                                intent_key: intent_key.clone(),
                                status: ActionReceiptStatus::Uncertain,
                                pre_action_cursor: existing.pre_action_cursor,
                                detail: existing.detail,
                            });
                            return uncertain_outcome(
                                &opts.repo,
                                target_label,
                                Some(head_sha),
                                &intent_key,
                                receipts,
                            );
                        }
                        IntentStatus::Aborted => {}
                    }
                }

                // Capture pre-action Sequence Cursor BEFORE mutating GitHub when a wait follows.
                let pre_action_cursor = if has_subsequent_wait {
                    let state_cursor = backend
                        .fetch_pr_state(&opts.repo, pr_num)
                        .ok()
                        .flatten()
                        .and_then(|s| s.cursor);
                    let cursor = max_cursor(last_wait_cursor.clone(), state_cursor);
                    if cursor.is_none() {
                        let mut out = VerdictOutput::simple(
                            Verdict::Unavailable,
                            &opts.repo,
                            target_label,
                            Some("PRE_ACTION_CURSOR_UNAVAILABLE".to_owned()),
                        );
                        out.head_sha = Some(head_sha);
                        out.action_receipts = receipts;
                        return out;
                    }
                    cursor
                } else {
                    None
                };

                // 2. Live pre-flight verification (unlocked network I/O).
                let live = match gh.verify_live_pr(&opts.repo, pr_num) {
                    Ok(s) => s,
                    Err(err) => {
                        let mut out = VerdictOutput::simple(
                            Verdict::Unavailable,
                            &opts.repo,
                            target_label,
                            Some(format!("live PR check failed before mutation: {err}")),
                        );
                        out.head_sha = Some(head_sha);
                        out.action_receipts = receipts;
                        return out;
                    }
                };
                if live.state != "open" {
                    receipts.push(ActionReceipt {
                        stage_index: *stage_index,
                        pr_number: Some(pr_num),
                        kind: action.receipt_kind(),
                        arg: action.arg_str().map(str::to_owned),
                        head_sha: head_sha.clone(),
                        intent_key,
                        status: ActionReceiptStatus::Superseded,
                        pre_action_cursor,
                        detail: Some(format!("PR state is '{}'", live.state)),
                    });
                    let mut out = VerdictOutput::simple(
                        Verdict::Superseded,
                        &opts.repo,
                        target_label,
                        Some("PR_NOT_OPEN".to_owned()),
                    );
                    out.head_sha = Some(head_sha);
                    out.action_receipts = receipts;
                    return out;
                }
                if live.head_sha != head_sha {
                    receipts.push(ActionReceipt {
                        stage_index: *stage_index,
                        pr_number: Some(pr_num),
                        kind: action.receipt_kind(),
                        arg: action.arg_str().map(str::to_owned),
                        head_sha: head_sha.clone(),
                        intent_key,
                        status: ActionReceiptStatus::Superseded,
                        pre_action_cursor,
                        detail: Some(truncate_detail(&format!(
                            "head drifted from {head_sha} to {}",
                            live.head_sha
                        ))),
                    });
                    let mut out = VerdictOutput::simple(
                        Verdict::Superseded,
                        &opts.repo,
                        target_label,
                        Some("HEAD_SHA_DRIFTED".to_owned()),
                    );
                    out.head_sha = Some(head_sha);
                    out.action_receipts = receipts;
                    return out;
                }

                // 3. Re-acquire lock -> re-check journal -> persist Attempting -> unlock before mutation.
                let reused_after_race = {
                    let _lock = match acquire_file_lock(&lock_path) {
                        Ok(g) => g,
                        Err(err) => {
                            let mut out = VerdictOutput::simple(
                                Verdict::Unavailable,
                                &opts.repo,
                                target_label,
                                Some(format!("failed to lock intent journal: {err}")),
                            );
                            out.head_sha = Some(head_sha);
                            out.action_receipts = receipts;
                            return out;
                        }
                    };
                    let mut journal = match load_intent_journal_locked(paths) {
                        Ok(j) => j,
                        Err(err) => {
                            let mut out = VerdictOutput::simple(
                                Verdict::Unavailable,
                                &opts.repo,
                                target_label,
                                Some(err),
                            );
                            out.head_sha = Some(head_sha);
                            out.action_receipts = receipts;
                            return out;
                        }
                    };
                    if let Some(existing) = journal
                        .records
                        .iter()
                        .find(|r| r.intent_key == intent_key)
                        .cloned()
                    {
                        match existing.status {
                            IntentStatus::Confirmed => Some(existing),
                            IntentStatus::Attempting
                            | IntentStatus::Uncertain
                            | IntentStatus::StaleAfterSend => {
                                receipts.push(ActionReceipt {
                                    stage_index: *stage_index,
                                    pr_number: Some(pr_num),
                                    kind: action.receipt_kind(),
                                    arg: action.arg_str().map(str::to_owned),
                                    head_sha: head_sha.clone(),
                                    intent_key: intent_key.clone(),
                                    status: ActionReceiptStatus::Uncertain,
                                    pre_action_cursor: existing.pre_action_cursor,
                                    detail: existing.detail,
                                });
                                return uncertain_outcome(
                                    &opts.repo,
                                    target_label,
                                    Some(head_sha),
                                    &intent_key,
                                    receipts,
                                );
                            }
                            IntentStatus::Aborted => None,
                        }
                    } else {
                        None
                    }
                    .map_or_else(
                        || {
                            upsert_intent(
                                &mut journal,
                                IntentRecord {
                                    intent_key: intent_key.clone(),
                                    repo: opts.repo.clone(),
                                    pr_number: pr_num,
                                    head_sha: head_sha.clone(),
                                    stage_index: *stage_index,
                                    action_kind: action.kind_str().to_owned(),
                                    action_arg: action.arg_str().map(str::to_owned),
                                    plan_digest: plan.plan_digest.clone(),
                                    status: IntentStatus::Attempting,
                                    pre_action_cursor: pre_action_cursor.clone(),
                                    updated_at: rfc3339_now_utc(),
                                    detail: None,
                                },
                            );
                            if let Err(err) = save_intent_journal_locked(paths, &journal) {
                                Err(err)
                            } else {
                                Ok(None)
                            }
                        },
                        |rec| Ok(Some(rec)),
                    )
                };

                match reused_after_race {
                    Err(err) => {
                        let mut out = VerdictOutput::simple(
                            Verdict::Unavailable,
                            &opts.repo,
                            target_label,
                            Some(format!(
                                "failed to persist intent journal before mutation: {err}"
                            )),
                        );
                        out.head_sha = Some(head_sha);
                        out.action_receipts = receipts;
                        return out;
                    }
                    Ok(Some(existing)) => {
                        if has_subsequent_wait
                            && action_anchor_since.is_none()
                            && existing.pre_action_cursor.is_some()
                        {
                            action_anchor_since = existing.pre_action_cursor.clone();
                        }
                        receipts.push(ActionReceipt {
                            stage_index: *stage_index,
                            pr_number: Some(pr_num),
                            kind: action.receipt_kind(),
                            arg: action.arg_str().map(str::to_owned),
                            head_sha,
                            intent_key,
                            status: ActionReceiptStatus::Reused,
                            pre_action_cursor: existing.pre_action_cursor,
                            detail: existing.detail,
                        });
                        continue;
                    }
                    Ok(None) => {}
                }

                // 4. Invoke mutating `gh` command (unlocked network I/O, single attempt).
                let result = match action {
                    LocalAction::LabelAdd { label } => gh.label_add(&opts.repo, pr_num, label),
                    LocalAction::RequestReview { reviewer } => {
                        gh.request_review(&opts.repo, pr_num, reviewer)
                    }
                    LocalAction::Enqueue => gh.enqueue(&live.node_id, &head_sha),
                    LocalAction::Wake => unreachable!("handled above"),
                };

                // 5. Re-acquire lock -> reload journal -> persist outcome -> unlock.
                match result {
                    Ok(detail) => {
                        let mut detail_opt = Some(detail);
                        persist_intent_outcome(
                            paths,
                            &lock_path,
                            IntentRecord {
                                intent_key: intent_key.clone(),
                                repo: opts.repo.clone(),
                                pr_number: pr_num,
                                head_sha: head_sha.clone(),
                                stage_index: *stage_index,
                                action_kind: action.kind_str().to_owned(),
                                action_arg: action.arg_str().map(str::to_owned),
                                plan_digest: plan.plan_digest.clone(),
                                status: IntentStatus::Confirmed,
                                pre_action_cursor: pre_action_cursor.clone(),
                                updated_at: rfc3339_now_utc(),
                                detail: detail_opt.clone(),
                            },
                            &mut detail_opt,
                        );
                        if has_subsequent_wait
                            && action_anchor_since.is_none()
                            && pre_action_cursor.is_some()
                        {
                            action_anchor_since = pre_action_cursor.clone();
                        }
                        receipts.push(ActionReceipt {
                            stage_index: *stage_index,
                            pr_number: Some(pr_num),
                            kind: action.receipt_kind(),
                            arg: action.arg_str().map(str::to_owned),
                            head_sha,
                            intent_key,
                            status: ActionReceiptStatus::Confirmed,
                            pre_action_cursor,
                            detail: detail_opt,
                        });
                    }
                    Err(GhMutationError::HeadMismatch(err)) => {
                        let mut detail_opt = Some(truncate_detail(&err));
                        persist_intent_outcome(
                            paths,
                            &lock_path,
                            IntentRecord {
                                intent_key: intent_key.clone(),
                                repo: opts.repo.clone(),
                                pr_number: pr_num,
                                head_sha: head_sha.clone(),
                                stage_index: *stage_index,
                                action_kind: action.kind_str().to_owned(),
                                action_arg: action.arg_str().map(str::to_owned),
                                plan_digest: plan.plan_digest.clone(),
                                status: IntentStatus::Aborted,
                                pre_action_cursor: pre_action_cursor.clone(),
                                updated_at: rfc3339_now_utc(),
                                detail: detail_opt.clone(),
                            },
                            &mut detail_opt,
                        );
                        receipts.push(ActionReceipt {
                            stage_index: *stage_index,
                            pr_number: Some(pr_num),
                            kind: action.receipt_kind(),
                            arg: action.arg_str().map(str::to_owned),
                            head_sha: head_sha.clone(),
                            intent_key,
                            status: ActionReceiptStatus::Superseded,
                            pre_action_cursor,
                            detail: detail_opt,
                        });
                        let mut out = VerdictOutput::simple(
                            Verdict::Superseded,
                            &opts.repo,
                            target_label,
                            Some("HEAD_SHA_DRIFTED".to_owned()),
                        );
                        out.head_sha = Some(head_sha);
                        out.action_receipts = receipts;
                        return out;
                    }
                    Err(err) => {
                        let mut detail_opt = Some(truncate_detail(err.message()));
                        persist_intent_outcome(
                            paths,
                            &lock_path,
                            IntentRecord {
                                intent_key: intent_key.clone(),
                                repo: opts.repo.clone(),
                                pr_number: pr_num,
                                head_sha: head_sha.clone(),
                                stage_index: *stage_index,
                                action_kind: action.kind_str().to_owned(),
                                action_arg: action.arg_str().map(str::to_owned),
                                plan_digest: plan.plan_digest.clone(),
                                status: IntentStatus::Uncertain,
                                pre_action_cursor: pre_action_cursor.clone(),
                                updated_at: rfc3339_now_utc(),
                                detail: detail_opt.clone(),
                            },
                            &mut detail_opt,
                        );
                        receipts.push(ActionReceipt {
                            stage_index: *stage_index,
                            pr_number: Some(pr_num),
                            kind: action.receipt_kind(),
                            arg: action.arg_str().map(str::to_owned),
                            head_sha: head_sha.clone(),
                            intent_key: intent_key.clone(),
                            status: ActionReceiptStatus::Uncertain,
                            pre_action_cursor,
                            detail: detail_opt,
                        });
                        return uncertain_outcome(
                            &opts.repo,
                            target_label,
                            Some(head_sha),
                            &intent_key,
                            receipts,
                        );
                    }
                }
            }
        }
    }

    let mut final_out = last_verdict.unwrap_or_else(|| {
        let mut out = VerdictOutput::simple(Verdict::Ready, &opts.repo, target_label, None);
        out.head_sha = single_pinned_head;
        out.cursor = last_wait_cursor;
        out
    });
    final_out.action_receipts = receipts;
    final_out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use crate::commands_registry::{CommandScope, expand_command, load_registry, register_command};

    fn make_paths(tmp: &Path) -> HostPaths {
        HostPaths::from_roots_with_state(
            &tmp.join("home"),
            &tmp.join("xdg_config"),
            &tmp.join("xdg_state"),
        )
    }

    struct MockBackend {
        states: RefCell<Vec<Option<PrStateSnapshot>>>,
        waits: RefCell<Vec<VerdictOutput>>,
        recorded_sinces: RefCell<Vec<Option<String>>>,
        on_wait: Option<Box<dyn Fn(usize)>>,
    }

    impl WaitAndStateBackend for MockBackend {
        fn fetch_pr_state(&self, _repo: &str, _pr: u64) -> Result<Option<PrStateSnapshot>, String> {
            let mut s = self.states.borrow_mut();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(s.remove(0))
            }
        }

        fn run_wait(&self, _spec: WaitSpec, since: Option<String>) -> VerdictOutput {
            let idx = self.recorded_sinces.borrow().len();
            self.recorded_sinces.borrow_mut().push(since);
            if let Some(cb) = &self.on_wait {
                cb(idx);
            }
            self.waits.borrow_mut().remove(0)
        }
    }

    struct MockGh {
        live: LivePrState,
        calls: RefCell<Vec<String>>,
        fail_mutation: bool,
    }

    impl GhExecutor for MockGh {
        fn resolve_head_sha(&self, _repo: &str, _pr: u64) -> Result<String, String> {
            Ok(self.live.head_sha.clone())
        }

        fn verify_live_pr(&self, _repo: &str, _pr: u64) -> Result<LivePrState, String> {
            self.calls.borrow_mut().push("verify".to_owned());
            Ok(self.live.clone())
        }

        fn label_add(&self, _repo: &str, _pr: u64, label: &str) -> Result<String, GhMutationError> {
            self.calls.borrow_mut().push(format!("label_add:{label}"));
            if self.fail_mutation {
                return Err(GhMutationError::Other("network reset".to_owned()));
            }
            Ok(format!("added label {label}"))
        }

        fn request_review(
            &self,
            _repo: &str,
            _pr: u64,
            reviewer: &str,
        ) -> Result<String, GhMutationError> {
            self.calls
                .borrow_mut()
                .push(format!("request_review:{reviewer}"));
            Ok(format!("requested review from {reviewer}"))
        }

        fn enqueue(
            &self,
            node_id: &str,
            expected_head_oid: &str,
        ) -> Result<String, GhMutationError> {
            self.calls
                .borrow_mut()
                .push(format!("enqueue:{node_id}:{expected_head_oid}"));
            Ok("enqueued".to_owned())
        }
    }

    #[test]
    fn trust_gating_pure_wait_bypass_digest_invalidation_and_dry_run() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir");

        // Write pure-wait and mutating repo commands.
        fs::write(
            repo_root.join(".wfg.yaml"),
            "commands:\n  check-ci: ci green\n  ship: ci green then label add ready-to-merge\n",
        )
        .expect("write .wfg.yaml");

        let reg = load_registry(&paths, Some(&repo_root)).expect("load");
        let sha1 = reg.repo_yaml_sha256.clone().expect("sha1");

        // 1. Untrusted mutating command is refused with exit 3 BLOCKED.
        let ship_plan = expand_command(&reg, "ship", &[], Some(42)).expect("expand ship");
        let opts = ExecutionOptions {
            repo: "acme/widgets".to_owned(),
            repo_root: Some(&repo_root),
            repo_yaml_sha256: Some(&sha1),
            head: Some("abc123".to_owned()),
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let gh = MockGh {
            live: LivePrState {
                state: "open".to_owned(),
                head_sha: "abc123".to_owned(),
                node_id: "PR_node1".to_owned(),
            },
            calls: RefCell::new(Vec::new()),
            fail_mutation: false,
        };
        let backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(Vec::new()),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let blocked = execute_plan(&paths, &ship_plan, &opts, "pr#42:ship", &backend, &gh);
        assert_eq!(blocked.verdict, Verdict::Blocked);
        assert_eq!(blocked.exit_code, 3);
        assert_eq!(blocked.reason.as_deref(), Some("REPO_COMMANDS_UNTRUSTED"));
        assert!(gh.calls.borrow().is_empty());

        // 2. --dry-run previews without mutating even when untrusted.
        let dry_opts = ExecutionOptions {
            dry_run: true,
            ..opts
        };
        let preview = build_dry_run_preview(&paths, &ship_plan, &dry_opts, "pr#42:ship");
        assert_eq!(preview.trust_state, "untrusted_missing");
        assert_eq!(preview.required_permissions, vec!["issues:write"]);
        assert_eq!(
            preview.action_receipts[0].status,
            ActionReceiptStatus::DryRun
        );
        assert!(!paths.intents_path.exists());

        // 3. Pure-wait .wfg.yaml command succeeds without trust!
        let wait_plan = expand_command(&reg, "check-ci", &[], Some(42)).expect("expand wait");
        let wait_backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(vec![VerdictOutput::simple(
                Verdict::Ready,
                "acme/widgets",
                "pr#42:check-ci",
                None,
            )]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let wait_opts = ExecutionOptions {
            repo: "acme/widgets".to_owned(),
            repo_root: Some(&repo_root),
            repo_yaml_sha256: Some(&sha1),
            head: Some("abc123".to_owned()),
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let wait_out = execute_plan(
            &paths,
            &wait_plan,
            &wait_opts,
            "pr#42:check-ci",
            &wait_backend,
            &gh,
        );
        assert_eq!(wait_out.exit_code, 0);

        // 4. Trusting enables mutation; trusted-repos.json is 0600.
        trust_repo(&paths, &repo_root, "acme/widgets", &sha1).expect("trust");
        assert_eq!(
            fs::symlink_metadata(&paths.trusted_repos_path)
                .expect("stat trust")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let run_backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(vec![VerdictOutput::simple(
                Verdict::Ready,
                "acme/widgets",
                "pr#42:ship",
                None,
            )]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let ok_out = execute_plan(
            &paths,
            &ship_plan,
            &wait_opts,
            "pr#42:ship",
            &run_backend,
            &gh,
        );
        assert_eq!(ok_out.exit_code, 0);
        assert_eq!(
            ok_out.action_receipts[0].status,
            ActionReceiptStatus::Confirmed
        );
        assert_eq!(
            fs::symlink_metadata(&paths.intents_path)
                .expect("stat intents")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 5. Editing .wfg.yaml invalidates digest and immediately blocks again.
        fs::write(
            repo_root.join(".wfg.yaml"),
            "commands:\n  check-ci: ci green\n  ship: ci green then label add different\n",
        )
        .expect("modify .wfg.yaml");
        let reg2 = load_registry(&paths, Some(&repo_root)).expect("reload");
        let sha2 = reg2.repo_yaml_sha256.clone().expect("sha2");
        let ship2 = expand_command(&reg2, "ship", &[], Some(42)).expect("expand ship2");
        let opts2 = ExecutionOptions {
            repo_yaml_sha256: Some(&sha2),
            ..wait_opts
        };
        let blocked2 = execute_plan(&paths, &ship2, &opts2, "pr#42:ship", &backend, &gh);
        assert_eq!(blocked2.verdict, Verdict::Blocked);
        assert_eq!(blocked2.exit_code, 3);
        assert!(
            blocked2
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("digest changed"))
        );
    }

    #[test]
    fn frozen_plan_ignores_mid_run_yaml_edits() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir");
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "ship",
            vec![],
            None,
            "ci green then label add original-label",
        )
        .expect("register");
        let reg = load_registry(&paths, Some(&repo_root)).expect("load");
        let sha = reg.repo_yaml_sha256.clone().expect("sha");
        trust_repo(&paths, &repo_root, "acme/widgets", &sha).expect("trust");
        let frozen_plan = expand_command(&reg, "ship", &[], Some(7)).expect("expand");

        let root_clone = repo_root.clone();
        let backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(vec![VerdictOutput::simple(
                Verdict::Ready,
                "acme/widgets",
                "pr#7:ship",
                None,
            )]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: Some(Box::new(move |_| {
                // Overwrite .wfg.yaml mid-run!
                let _ = fs::write(
                    root_clone.join(".wfg.yaml"),
                    "commands:\n  ship: ci green then label add tampered-label\n",
                );
            })),
        };
        let gh = MockGh {
            live: LivePrState {
                state: "open".to_owned(),
                head_sha: "deadbeef".to_owned(),
                node_id: "PR_7".to_owned(),
            },
            calls: RefCell::new(Vec::new()),
            fail_mutation: false,
        };
        let opts = ExecutionOptions {
            repo: "acme/widgets".to_owned(),
            repo_root: Some(&repo_root),
            repo_yaml_sha256: Some(&sha),
            head: Some("deadbeef".to_owned()),
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let out = execute_plan(&paths, &frozen_plan, &opts, "pr#7:ship", &backend, &gh);
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            *gh.calls.borrow(),
            vec!["verify".to_owned(), "label_add:original-label".to_owned()]
        );
    }

    #[test]
    fn refuses_symlinked_trust_store_and_intent_journal() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        fs::create_dir_all(&paths.config_dir).expect("mkdir cfg");
        fs::create_dir_all(&paths.state_dir).expect("mkdir state");

        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, b"{}").expect("write decoy");

        symlink(&decoy, &paths.trusted_repos_path).expect("symlink trust");
        assert!(load_trust_store(&paths).is_err());

        symlink(&decoy, &paths.intents_path).expect("symlink intents");
        assert!(load_intent_journal_locked(&paths).is_err());
    }

    #[test]
    fn mocked_gh_binary_cursor_capture_drift_abort_enqueue_review_and_single_attempt_journal() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        let log_file = tmp.path().join("gh.log");
        let mode_file = tmp.path().join("gh.mode");
        fs::write(&mode_file, "ok").expect("write mode");

        let gh_script = bin_dir.join("gh");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode}")
stdin_data=""
case "$*" in
  *"--input -"*) stdin_data=$(cat) ;;
esac
printf 'ARGV:%s|STDIN:%s\n' "$*" "$stdin_data" >> "{log}"
case "$*" in
  "pr view "*)
    printf '{{"headRefOid":"sha_pinned_111"}}\n'
    ;;
  "api --method POST repos/"*"/pulls/"*"/requested_reviewers"*)
    if [ "$mode" = "fail_mut" ]; then
      echo "simulated 502" >&2
      exit 1
    fi
    printf '{{}}\n'
    ;;
  "api --method POST repos/"*"/issues/"*"/labels"*)
    if [ "$mode" = "fail_mut" ]; then
      echo "simulated timeout" >&2
      exit 1
    fi
    printf '[]\n'
    ;;
  "api repos/"*"/pulls/"*)
    if [ "$mode" = "drift" ]; then
      printf '{{"state":"open","head":{{"sha":"sha_drifted_999"}},"node_id":"PR_node_42"}}\n'
    elif [ "$mode" = "closed" ]; then
      printf '{{"state":"closed","head":{{"sha":"sha_pinned_111"}},"node_id":"PR_node_42"}}\n'
    else
      printf '{{"state":"open","head":{{"sha":"sha_pinned_111"}},"node_id":"PR_node_42"}}\n'
    fi
    ;;
  "api graphql"*)
    if [ "$mode" = "fail_mut" ]; then
      echo "simulated graphql error" >&2
      exit 1
    elif [ "$mode" = "head_mismatch_stdout" ]; then
      printf '{{"errors":[{{"message":"expectedHeadOid does not match current head OID"}}]}}\n'
      exit 1
    fi
    printf '{{"data":{{"enqueuePullRequest":{{"mergeQueueEntry":{{"id":"MQE_1","position":1,"state":"QUEUED"}}}}}}}}\n'
    ;;
  *)
    echo "unexpected gh args: $*" >&2
    exit 2
    ;;
esac
"#,
            mode = mode_file.display(),
            log = log_file.display()
        );
        fs::write(&gh_script, script).expect("write fake gh");
        fs::set_permissions(&gh_script, fs::Permissions::from_mode(0o755)).expect("chmod +x");

        let gh = GhCommandRunner::with_binary(gh_script);
        let reg = load_registry(&paths, None).expect("empty reg");

        // 1. Full wait -> label add -> wait chain captures pre-action cursor & passes --since.
        let plan = crate::commands_registry::expand_expression(
            &reg,
            "ci green then label add needs-review then review from review-bot",
            Some(42),
        )
        .expect("expand chain");

        let mut wait1 = VerdictOutput::simple(Verdict::Ready, "acme/app", "pr#42", None);
        wait1.cursor = Some("seq_10".to_owned());
        let mut wait2 = VerdictOutput::simple(Verdict::Reviewed, "acme/app", "pr#42", None);
        wait2.cursor = Some("seq_25".to_owned());

        let backend = MockBackend {
            states: RefCell::new(vec![
                // auto-pin head SHA
                Some(PrStateSnapshot {
                    head_sha: Some("sha_pinned_111".to_owned()),
                    cursor: Some("seq_10".to_owned()),
                }),
                // pre-action cursor snapshot (newer than wait1!)
                Some(PrStateSnapshot {
                    head_sha: Some("sha_pinned_111".to_owned()),
                    cursor: Some("seq_15".to_owned()),
                }),
            ]),
            waits: RefCell::new(vec![wait1, wait2]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let opts = ExecutionOptions {
            repo: "acme/app".to_owned(),
            repo_root: None,
            repo_yaml_sha256: None,
            head: None,
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let out = execute_plan(&paths, &plan, &opts, "pr#42:chain", &backend, &gh);
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.action_receipts.len(), 1);
        assert_eq!(
            out.action_receipts[0].status,
            ActionReceiptStatus::Confirmed
        );
        assert_eq!(
            out.action_receipts[0].pre_action_cursor.as_deref(),
            Some("seq_15")
        );
        assert_eq!(
            *backend.recorded_sinces.borrow(),
            vec![None, Some("seq_15".to_owned())]
        );

        let log1 = fs::read_to_string(&log_file).expect("read log");
        assert!(log1.contains("POST repos/acme/app/issues/42/labels"));
        assert!(log1.contains(r#"{"labels":["needs-review"]}"#));

        // 2. Re-running the exact same confirmed intent reuses receipt (zero duplicate POSTs).
        fs::write(&log_file, "").expect("clear log");
        let backend_reuse = MockBackend {
            states: RefCell::new(vec![Some(PrStateSnapshot {
                head_sha: Some("sha_pinned_111".to_owned()),
                cursor: Some("seq_25".to_owned()),
            })]),
            waits: RefCell::new(vec![
                VerdictOutput::simple(Verdict::Ready, "acme/app", "pr#42", None),
                VerdictOutput::simple(Verdict::Reviewed, "acme/app", "pr#42", None),
            ]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let reuse_out = execute_plan(&paths, &plan, &opts, "pr#42:chain", &backend_reuse, &gh);
        assert_eq!(reuse_out.exit_code, 0);
        assert_eq!(
            reuse_out.action_receipts[0].status,
            ActionReceiptStatus::Reused
        );
        assert!(fs::read_to_string(&log_file).expect("read log").is_empty());

        // 3. Head drift aborts with exit 5 SUPERSEDED and zero mutation calls.
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "drift").expect("set drift");
        let drift_plan =
            crate::commands_registry::expand_expression(&reg, "label add ship-it", Some(42))
                .expect("expand drift");
        let drift_opts = ExecutionOptions {
            head: Some("sha_pinned_111".to_owned()),
            ..opts
        };
        let drift_backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(Vec::new()),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let drift_out = execute_plan(
            &paths,
            &drift_plan,
            &drift_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(drift_out.verdict, Verdict::Superseded);
        assert_eq!(drift_out.exit_code, 5);
        assert_eq!(drift_out.reason.as_deref(), Some("HEAD_SHA_DRIFTED"));
        let log_drift = fs::read_to_string(&log_file).expect("read drift log");
        assert!(!log_drift.contains("--method POST"));

        // 4. request-review (user login + org/team slug) and enqueue (expectedHeadOid).
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "ok").expect("set ok");
        let multi_plan = crate::commands_registry::expand_expression(
            &reg,
            "request-review octocat then request-review acme/reviewers then enqueue",
            Some(42),
        )
        .expect("expand multi");
        let multi_out = execute_plan(
            &paths,
            &multi_plan,
            &drift_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(multi_out.exit_code, 0);
        assert_eq!(multi_out.action_receipts.len(), 3);
        let log_multi = fs::read_to_string(&log_file).expect("read multi log");
        assert!(log_multi.contains(r#"{"reviewers":["octocat"]}"#));
        assert!(log_multi.contains(r#"{"team_reviewers":["reviewers"]}"#));
        assert!(log_multi.contains("enqueuePullRequest"));
        assert!(log_multi.contains("expectedHeadOid=sha_pinned_111"));

        // 5. Ambiguous/failed gh mutation records `uncertain`, blocking subsequent blind retry!
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "fail_mut").expect("set fail_mut");
        let fail_plan =
            crate::commands_registry::expand_expression(&reg, "label add risky", Some(42))
                .expect("expand fail");
        let fail1 = execute_plan(
            &paths,
            &fail_plan,
            &drift_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(fail1.verdict, Verdict::Unavailable);
        assert_eq!(fail1.exit_code, 6);
        assert!(
            fail1
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("ACTION_OUTCOME_UNCERTAIN"))
        );
        let intent_key = fail1.action_receipts[0].intent_key.clone();
        assert!(
            fail1
                .reason
                .as_deref()
                .is_some_and(|r| r.contains(&intent_key))
        );

        // Second run must refuse to invoke gh POST again!
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "ok").expect("set ok");
        let fail2 = execute_plan(
            &paths,
            &fail_plan,
            &drift_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(fail2.verdict, Verdict::Unavailable);
        assert_eq!(fail2.exit_code, 6);
        assert!(
            fail2
                .reason
                .as_deref()
                .is_some_and(|r| r.contains(&intent_key))
        );
        assert!(fs::read_to_string(&log_file).expect("read log2").is_empty());

        // --follow-head rejected on mutating plan with exit 2.
        let follow_opts = ExecutionOptions {
            follow_head: true,
            ..drift_opts.clone()
        };
        let follow_out = execute_plan(
            &paths,
            &fail_plan,
            &follow_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(follow_out.verdict, Verdict::UsageError);
        assert_eq!(follow_out.exit_code, 2);

        // 6. Closed PR returns exit 5 PR_NOT_OPEN without mutating.
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "closed").expect("set closed");
        let closed_plan =
            crate::commands_registry::expand_expression(&reg, "label add closed-test", Some(42))
                .expect("expand closed");
        let closed_out = execute_plan(
            &paths,
            &closed_plan,
            &drift_opts,
            "pr#42",
            &drift_backend,
            &gh,
        );
        assert_eq!(closed_out.verdict, Verdict::Superseded);
        assert_eq!(closed_out.exit_code, 5);
        assert_eq!(closed_out.reason.as_deref(), Some("PR_NOT_OPEN"));

        // 7. enqueue GraphQL expectedHeadOid mismatch (printed on stdout with exit 1) -> exit 5 SUPERSEDED + Aborted (does not poison journal).
        fs::write(&log_file, "").expect("clear log");
        fs::write(&mode_file, "head_mismatch_stdout").expect("set mismatch");
        let enq_plan = crate::commands_registry::expand_expression(&reg, "enqueue", Some(42))
            .expect("expand enqueue");
        let enq_mismatch =
            execute_plan(&paths, &enq_plan, &drift_opts, "pr#42", &drift_backend, &gh);
        assert_eq!(enq_mismatch.verdict, Verdict::Superseded);
        assert_eq!(enq_mismatch.exit_code, 5);
        assert_eq!(enq_mismatch.reason.as_deref(), Some("HEAD_SHA_DRIFTED"));
        let lock_path = paths.state_dir.join("intents.json.lock");
        let _lock = acquire_file_lock(&lock_path).expect("lock journal");
        let journal = load_intent_journal_locked(&paths).expect("load journal");
        let enq_key = enq_mismatch.action_receipts[0].intent_key.clone();
        let enq_rec = journal
            .records
            .iter()
            .find(|r| r.intent_key == enq_key)
            .expect("enqueue record exists");
        assert_eq!(enq_rec.status, IntentStatus::Aborted);
    }

    #[test]
    fn multi_pr_per_pr_head_pinning_mixed_scope_trust_and_missing_pre_action_cursor() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        // Repo pure-wait command gating a personal mutation MUST still require `wfg trust`!
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "repo-gate",
            vec![],
            None,
            "ci green",
        )
        .expect("register repo-gate");
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Personal,
            "personal-ship",
            vec![],
            None,
            "repo-gate then label add ready",
        )
        .expect("register personal-ship");

        let reg = load_registry(&paths, Some(&repo_root)).expect("load reg");
        let sha = reg.repo_yaml_sha256.clone().expect("sha");
        let mixed_plan = expand_command(&reg, "personal-ship", &[], Some(42)).expect("expand");
        assert!(mixed_plan.uses_repo_scope);
        assert!(mixed_plan.has_mutations);

        struct PerPrGh {
            calls: RefCell<Vec<String>>,
        }
        impl GhExecutor for PerPrGh {
            fn resolve_head_sha(&self, _repo: &str, pr: u64) -> Result<String, String> {
                Ok(format!("sha_pr_{pr}"))
            }
            fn verify_live_pr(&self, _repo: &str, pr: u64) -> Result<LivePrState, String> {
                Ok(LivePrState {
                    state: "open".to_owned(),
                    head_sha: format!("sha_pr_{pr}"),
                    node_id: format!("PR_{pr}"),
                })
            }
            fn label_add(
                &self,
                _repo: &str,
                pr: u64,
                label: &str,
            ) -> Result<String, GhMutationError> {
                self.calls.borrow_mut().push(format!("label:{pr}:{label}"));
                Ok("ok".to_owned())
            }
            fn request_review(
                &self,
                _repo: &str,
                _pr: u64,
                _reviewer: &str,
            ) -> Result<String, GhMutationError> {
                Ok("ok".to_owned())
            }
            fn enqueue(&self, _node_id: &str, _expected: &str) -> Result<String, GhMutationError> {
                Ok("ok".to_owned())
            }
        }
        let gh = PerPrGh {
            calls: RefCell::new(Vec::new()),
        };
        let opts = ExecutionOptions {
            repo: "acme/app".to_owned(),
            repo_root: Some(&repo_root),
            repo_yaml_sha256: Some(&sha),
            head: None,
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let empty_backend = MockBackend {
            states: RefCell::new(Vec::new()),
            waits: RefCell::new(Vec::new()),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let blocked = execute_plan(&paths, &mixed_plan, &opts, "pr#42", &empty_backend, &gh);
        assert_eq!(blocked.verdict, Verdict::Blocked);
        assert_eq!(blocked.exit_code, 3);
        assert_eq!(blocked.reason.as_deref(), Some("REPO_COMMANDS_UNTRUSTED"));

        // Multi-PR mutating chain: reject ambiguous --head, pin each PR independently otherwise.
        let multi_pr_plan = crate::commands_registry::expand_expression(
            &reg,
            "pr 10 label add a then pr 11 label add b",
            None,
        )
        .expect("expand multi pr");
        let ambig_opts = ExecutionOptions {
            repo: "acme/app".to_owned(),
            repo_root: None,
            repo_yaml_sha256: None,
            head: Some("sha_only_one".to_owned()),
            follow_head: false,
            initial_since: None,
            timeout_secs: 60,
            dry_run: false,
        };
        let ambig_out = execute_plan(
            &paths,
            &multi_pr_plan,
            &ambig_opts,
            "chain",
            &empty_backend,
            &gh,
        );
        assert_eq!(ambig_out.verdict, Verdict::UsageError);
        assert_eq!(ambig_out.exit_code, 2);

        let auto_opts = ExecutionOptions {
            head: None,
            ..ambig_opts
        };
        let multi_out = execute_plan(
            &paths,
            &multi_pr_plan,
            &auto_opts,
            "chain",
            &empty_backend,
            &gh,
        );
        assert_eq!(multi_out.exit_code, 0);
        assert_eq!(multi_out.action_receipts[0].head_sha, "sha_pr_10");
        assert_eq!(multi_out.action_receipts[1].head_sha, "sha_pr_11");

        // Pre-action cursor unavailable aborts BEFORE mutating with exit 6.
        let cursor_plan = crate::commands_registry::expand_expression(
            &reg,
            "label add needs-wait then ci green",
            Some(99),
        )
        .expect("expand cursor plan");
        let gh2 = PerPrGh {
            calls: RefCell::new(Vec::new()),
        };
        let no_cursor_out = execute_plan(
            &paths,
            &cursor_plan,
            &auto_opts,
            "pr#99",
            &empty_backend,
            &gh2,
        );
        assert_eq!(no_cursor_out.verdict, Verdict::Unavailable);
        assert_eq!(no_cursor_out.exit_code, 6);
        assert_eq!(
            no_cursor_out.reason.as_deref(),
            Some("PRE_ACTION_CURSOR_UNAVAILABLE")
        );
        assert!(gh2.calls.borrow().is_empty());

        // Consecutive mutations before a wait preserve the earliest pre-action cursor anchor.
        let back_to_back = crate::commands_registry::expand_expression(
            &reg,
            "label add bot-a then request-review bot-b then review from bot-a",
            Some(55),
        )
        .expect("expand back-to-back");
        let b2b_backend = MockBackend {
            states: RefCell::new(vec![
                // auto-pin PR #55
                Some(PrStateSnapshot {
                    head_sha: Some("sha_pr_55".to_owned()),
                    cursor: Some("seq_10".to_owned()),
                }),
                // pre-action cursor before Stage 0 (label add bot-a)
                Some(PrStateSnapshot {
                    head_sha: Some("sha_pr_55".to_owned()),
                    cursor: Some("seq_10".to_owned()),
                }),
                // pre-action cursor before Stage 1 (request-review bot-b) is newer!
                Some(PrStateSnapshot {
                    head_sha: Some("sha_pr_55".to_owned()),
                    cursor: Some("seq_12".to_owned()),
                }),
            ]),
            waits: RefCell::new(vec![VerdictOutput::simple(
                Verdict::Reviewed,
                "acme/app",
                "pr#55",
                None,
            )]),
            recorded_sinces: RefCell::new(Vec::new()),
            on_wait: None,
        };
        let b2b_out = execute_plan(
            &paths,
            &back_to_back,
            &auto_opts,
            "pr#55",
            &b2b_backend,
            &gh,
        );
        assert_eq!(b2b_out.exit_code, 0);
        assert_eq!(
            b2b_out.action_receipts[0].pre_action_cursor.as_deref(),
            Some("seq_10")
        );
        assert_eq!(
            b2b_out.action_receipts[1].pre_action_cursor.as_deref(),
            Some("seq_12")
        );
        assert_eq!(
            *b2b_backend.recorded_sinces.borrow(),
            vec![Some("seq_10".to_owned())]
        );
    }
}
