use std::cell::Cell;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode as ProcessExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use wfg_mux::{
    GatewayConnector, MuxConfig, MuxDaemon, MuxError, append_file_0600, check_not_symlink_target,
    default_socket_path, http_get_json, install_shutdown_handlers, ping_socket, send_mux_request,
    subscribe_with_fallback_streaming, verify_secure_dir, verify_socket_file,
};
use wfg_proto::parse::{
    parse_cursor, parse_quiet_hours, parse_quiet_req, parse_settle_secs, parse_timeout_secs,
    parse_window_secs, validate_gateway_url, validate_machine_key, validate_repo_slug,
};
use wfg_proto::{
    CiUntil, ExitCode, IssueEventMode, MuxRequest, MuxResponse, PrMode, QuietReq, QuietStream,
    SubscriptionSpec, Verdict, VerdictOutput, WaitSpec, WaitTarget, WatchSpec,
};
use zeroize::Zeroizing;

mod actions;
mod commands_registry;
mod config;
mod detached;
mod docs;
mod setup;

use actions::{
    ExecutionOptions, GhCommandRunner, PrStateSnapshot, WaitAndStateBackend, build_dry_run_preview,
    check_repo_trust, execute_plan, revoke_repo_trust, trust_repo,
};
use commands_registry::{
    CommandRegistry, CommandScope, ExpandedPlan, expand_command, expand_expression, load_registry,
    register_command, unregister_command, validate_registry,
};
use config::{
    Credentials, DEFAULT_GATEWAY_URL, HostPaths, SkillState, check_config_permissions,
    check_skill_drift, detect_git_root, detect_repo_from_git, detect_repo_from_git_in, detect_scro,
    install_skill_files, load_credentials_file, load_runtime_credentials, save_credentials_file,
    uninstall_files,
};
use detached::{
    DestinationsArgs, DestinationsCommand, DetachOptions, InboxArgs, InboxCommand, WaitsArgs,
    WaitsCommand, emit_simple_error, register_detached_wait_http, run_destinations_add,
    run_destinations_list, run_destinations_remove, run_destinations_verify, run_inbox_ack,
    run_inbox_claim, run_inbox_list, run_waits_cancel, run_waits_list,
};
use docs::{find_topic, format_topic_index};
use setup::{
    DEFAULT_GITHUB_CLIENT_ID, HttpAuthFlowClient, default_sleep, run_device_flow_exchange,
};

#[derive(Debug, Parser)]
#[command(
    name = "wfg",
    version,
    about = "Wait on GitHub events via push and coalesced digests instead of polling."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Wait on one or more pull requests.
    Pr(PrArgs),
    /// Wait on a reactive composite expression across one or more pull requests.
    Expr(ExprArgs),
    /// Expand and execute a custom command or chained workflow (supporting local actions).
    Chain(ChainArgs),
    /// Register or update a custom command in personal, repo (.wfg.yaml), or local (.wfg.local.yaml) scope.
    Register(RegisterArgs),
    /// Remove a custom command from personal, repo (.wfg.yaml), or local (.wfg.local.yaml) scope.
    Unregister(UnregisterArgs),
    /// List registered custom commands across personal, repo, and local scopes.
    Commands(CommandsArgs),
    /// Show the definition, scope, parameters, and trust status of a custom command.
    Describe(DescribeArgs),
    /// Expand a custom command into its frozen plan stages without executing.
    Expand(ExpandArgs),
    /// Validate all loaded custom command definitions across every scope offline.
    Validate(ValidateArgs),
    /// Trust or revoke the current repository's .wfg.yaml digest for mutating local actions.
    Trust(TrustArgs),
    /// Parse and validate a composite expression offline without contacting the Gateway.
    Check(CheckArgs),
    /// Inspect cached repository or pull request state and current blockers without waiting.
    Explain(ExplainArgs),
    /// Wait on a GitHub Actions workflow run.
    Run(RunArgs),
    /// Wait on a commit status context.
    Status(StatusArgs),
    /// Wait on an issue event.
    Issue(IssueArgs),
    /// Wait on a release event.
    Release(ReleaseArgs),
    /// Wait on a deployment status event.
    Deploy(DeployArgs),
    /// Wait on an arbitrary normalized webhook event key.
    Event(EventArgs),
    /// Manage durable detached waits registered with the Gateway.
    Waits(WaitsArgs),
    /// Inspect, claim, and acknowledge verdicts in the pull inbox.
    Inbox(InboxArgs),
    /// Manage verified HTTPS wakeup destinations for detached waits.
    Destinations(DestinationsArgs),
    /// Monitor ongoing repository or PR activity in Digest Windows or real-time bursts.
    Watch(WatchArgs),
    /// Manage the Local Multiplexer daemon.
    Mux(MuxArgs),
    /// Authenticate with GitHub Device Flow, store a Machine Key, and install SKILL.md.
    Setup(SetupArgs),
    /// Check credential permissions, scro integration, skill drift, and Local Multiplexer health.
    Doctor(DoctorArgs),
    /// Check version and print safe upgrade instructions.
    Update,
    /// Stop the Local Multiplexer and remove installed skill files (and config with --purge).
    Uninstall(UninstallArgs),
    /// Print or install the embedded agent skill Markdown offline.
    Skill(SkillArgs),
    /// Print offline documentation and canonical waitforgit.dev links.
    Docs {
        /// Optional topic name or alias (overview, pr, run, watch, self-hosting, security, exit-codes, setup, cli, continuous-watch).
        topic: Option<String>,
    },
}

#[derive(Debug, Args)]
struct SkillArgs {
    /// Install SKILL.md to ~/.agents/skills/wfg/SKILL.md and ~/.claude/skills/wfg/SKILL.md offline.
    #[arg(long)]
    install: bool,
    /// Emit structured JSON output when installing.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UntilArg {
    Green,
    Complete,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IssueOnArg {
    Comment,
    Label,
    Closed,
    Assigned,
}

#[derive(Debug, Args)]
struct CommonWaitFlags {
    /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
    #[arg(long)]
    repo: Option<String>,
    /// Maximum wait duration (`1s..=72h`, explicit unit suffix required).
    #[arg(long, default_value = "1h")]
    timeout: String,
    /// Emit a single JSON verdict or digest record on stdout.
    #[arg(long)]
    json: bool,
    /// Emit diagnostic progress messages on stderr while keeping stdout quiet.
    #[arg(long)]
    progress: bool,
    /// Bypass the Local Multiplexer daemon and connect directly to the Gateway.
    #[arg(long)]
    no_mux: bool,
    /// Register a durable detached wait on the Gateway and exit immediately.
    #[arg(long)]
    detach: bool,
    /// Verified wakeup destination ID (`dst_...`) to notify when the detached wait completes (requires --detach).
    #[arg(long)]
    destination: Option<String>,
    /// Client idempotency key deduplicated per owner, repo, and intent ID (requires --detach).
    #[arg(long)]
    intent_id: Option<String>,
    /// Optional human-readable label for the detached wait (requires --detach).
    #[arg(long)]
    label: Option<String>,
}

impl CommonWaitFlags {
    fn detach_options(&self, until_action: bool) -> DetachOptions {
        DetachOptions {
            detach: self.detach,
            destination: self.destination.clone(),
            intent_id: self.intent_id.clone(),
            label: self.label.clone(),
            until_action,
        }
    }
}

#[derive(Debug, Args)]
struct ExprArgs {
    /// Reactive composite expression (e.g. `pr 10 merged and pr 11 mergeable`).
    expression: String,
    /// Default pull request number for clauses without an explicit `pr <n>` prefix.
    #[arg(long)]
    pr: Option<u64>,
    /// Pin the wait to a specific commit SHA (returns exit 5 SUPERSEDED on new push).
    #[arg(long)]
    head: Option<String>,
    /// Follow newly pushed head commits instead of exiting 5 SUPERSEDED.
    #[arg(long)]
    follow_head: bool,
    /// Ignore occurrence events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    Personal,
    Repo,
    Local,
}

impl From<ScopeArg> for CommandScope {
    fn from(s: ScopeArg) -> Self {
        match s {
            ScopeArg::Personal => Self::Personal,
            ScopeArg::Repo => Self::Repo,
            ScopeArg::Local => Self::Local,
        }
    }
}

#[derive(Debug, Args)]
struct RegisterArgs {
    /// Custom command name (lowercase ASCII `[a-z][a-z0-9_-]*`).
    name: String,
    /// Expression or chained command body.
    expression: String,
    /// Scope to write to (`personal`, `repo`, or `local`). Defaults to `repo` inside a git checkout.
    #[arg(long, value_enum)]
    scope: Option<ScopeArg>,
    /// Declare a positional parameter name (repeatable, referenced as `$name`).
    #[arg(long = "param")]
    params: Vec<String>,
    /// Optional human-readable description.
    #[arg(long)]
    description: Option<String>,
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UnregisterArgs {
    /// Custom command name to remove.
    name: String,
    /// Scope to remove from (`personal`, `repo`, or `local`). Defaults to `repo` inside a git checkout.
    #[arg(long, value_enum)]
    scope: Option<ScopeArg>,
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CommandsArgs {
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Repository slug override for trust status lookup.
    #[arg(long)]
    repo: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DescribeArgs {
    /// Custom command name to inspect.
    name: String,
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Repository slug override for trust status lookup.
    #[arg(long)]
    repo: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExpandArgs {
    /// Custom command name to expand.
    name: String,
    /// Positional parameter values for the command.
    #[arg(value_name = "ARG")]
    args: Vec<String>,
    /// Default pull request number for clauses and actions.
    #[arg(long)]
    pr: Option<u64>,
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Repository slug override for trust status lookup.
    #[arg(long)]
    repo: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateArgs {
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TrustArgs {
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    /// Repository slug override (`owner/repo`).
    #[arg(long)]
    repo: Option<String>,
    /// Revoke trust for the repository's `.wfg.yaml`.
    #[arg(long)]
    revoke: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ChainArgs {
    /// Expression, custom command, or chained workflow containing `then` stages.
    expression: String,
    /// Default pull request number for clauses and actions without an explicit `pr <n>` prefix.
    #[arg(long)]
    pr: Option<u64>,
    /// Pin execution to a specific commit SHA (returns exit 5 SUPERSEDED on new push or drift).
    #[arg(long)]
    head: Option<String>,
    /// Follow newly pushed head commits (rejected with exit 2 for mutating chains).
    #[arg(long)]
    follow_head: bool,
    /// Ignore occurrence events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    /// Preview expanded stages, plan digest, trust state, and permissions without mutating or connecting.
    #[arg(long)]
    dry_run: bool,
    /// Register only the pre-mutation wait stage when detaching a mutating chain (requires --detach).
    #[arg(long)]
    until_action: bool,
    /// Repository root directory override.
    #[arg(long)]
    repo_root: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Reactive composite expression to parse and validate offline.
    expression: String,
    /// Default pull request number for clauses without an explicit `pr <n>` prefix.
    #[arg(long)]
    pr: Option<u64>,
    /// Emit structured JSON analysis on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExplainArgs {
    /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
    #[arg(long)]
    repo: Option<String>,
    /// Pull request number to explain (omit for repository summary).
    #[arg(long)]
    pr: Option<u64>,
    /// Pin explanation to a specific commit SHA.
    #[arg(long)]
    head: Option<String>,
    /// Ignore matching check or status names (glob pattern, repeatable).
    #[arg(long)]
    ignore: Vec<String>,
    /// Quiet requirement (`<stream>=<duration>`, e.g. `review=2m`).
    #[arg(long)]
    quiet: Vec<String>,
    /// Emit a single JSON object on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct PrArgs {
    /// Optional `<number>` and/or `<mode>` (`ready|ci|quiet|review|comment|label|queue|closed|explain`).
    #[arg(value_name = "ARG")]
    positionals: Vec<String>,
    /// Comma-separated list of pull request numbers to wait on together.
    #[arg(long, value_delimiter = ',')]
    prs: Vec<u64>,
    /// Path to a file containing pull request numbers (one per line or comma-separated).
    #[arg(long)]
    prs_file: Option<String>,
    /// Pin the wait to a specific commit SHA (returns exit 5 SUPERSEDED on new push).
    #[arg(long)]
    head: Option<String>,
    /// Follow newly pushed head commits instead of exiting 5 SUPERSEDED.
    #[arg(long)]
    follow_head: bool,
    /// CI completion condition (`green` waits for checks to pass -> `GREEN`; `complete` waits for all checks to settle -> `COMPLETE`).
    #[arg(long, value_enum, default_value_t = UntilArg::Green)]
    until: UntilArg,
    /// Exit immediately with `CI_FAILED` on the first non-ignored failing check.
    #[arg(long)]
    fail_fast: bool,
    /// Ignore matching check or status names (glob pattern, repeatable).
    #[arg(long)]
    ignore: Vec<String>,
    /// Require a matching check name to register before reporting READY or GREEN (glob pattern, repeatable).
    #[arg(long)]
    await_check: Vec<String>,
    /// Do not block `ready` on unresolved review threads (`THREADS_OPEN`).
    #[arg(long)]
    allow_threads: bool,
    /// Match reviews from the specified GitHub login.
    #[arg(long)]
    reviewer: Option<String>,
    /// Match HTML comment markers `<!-- <MARKER> -->` inside comments/reviews (accepts bare `tag` or `<!-- tag -->`).
    #[arg(long)]
    marker: Option<String>,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    /// Exclude reviews or comments from the specified GitHub login (repeatable).
    #[arg(long)]
    exclude_author: Vec<String>,
    /// Match pull request label additions matching the label name (repeatable).
    #[arg(long)]
    added: Vec<String>,
    /// Match pull request label removals matching the label name (repeatable).
    #[arg(long)]
    removed: Vec<String>,
    /// Startup Gap grace duration after push or cancellation (explicit unit suffix required).
    #[arg(long, default_value = "90s")]
    cancel_grace: String,
    /// Require silence on a stream (`<stream>=<duration>`, e.g. `review=2m`, repeatable).
    #[arg(long)]
    quiet: Vec<String>,
    /// Preview expanded custom command or chain stages without mutating or connecting.
    #[arg(long)]
    dry_run: bool,
    /// Register only the pre-mutation wait stage when detaching a mutating command or chain (requires --detach).
    #[arg(long)]
    until_action: bool,
    /// Repository root directory override for `.wfg.yaml` and `.wfg.local.yaml`.
    #[arg(long)]
    repo_root: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// GitHub Actions workflow run ID to wait on.
    run_id: Option<u64>,
    /// Workflow filename or name to match (e.g. `ci.yml`).
    #[arg(long)]
    workflow: Option<String>,
    /// Commit SHA to filter workflow runs.
    #[arg(long)]
    sha: Option<String>,
    /// Branch name to filter workflow runs.
    #[arg(long)]
    branch: Option<String>,
    /// Specific workflow run attempt number to wait on (must be >= 1).
    #[arg(long)]
    attempt: Option<u64>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Commit SHA whose status context is awaited.
    #[arg(long)]
    sha: String,
    /// Commit status context name or glob pattern (e.g. `deploy/*`).
    #[arg(long)]
    context: String,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct IssueArgs {
    /// Issue number to wait on.
    number: u64,
    /// Issue event mode to wait for (`comment|label|closed|assigned`).
    #[arg(long, value_enum, default_value_t = IssueOnArg::Comment)]
    on: IssueOnArg,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    /// Exclude comments from the specified GitHub login (repeatable).
    #[arg(long)]
    exclude_author: Vec<String>,
    /// Match issue label additions matching the label name (repeatable).
    #[arg(long)]
    added: Vec<String>,
    /// Match issue label removals matching the label name (repeatable).
    #[arg(long)]
    removed: Vec<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct ReleaseArgs {
    /// Optional release tag name or pattern to match.
    tag: Option<String>,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct DeployArgs {
    /// Optional deployment environment name (e.g. `production`).
    #[arg(long)]
    environment: Option<String>,
    /// Optional commit SHA to match deployment status events.
    #[arg(long)]
    sha: Option<String>,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct EventArgs {
    /// Normalized webhook event key or glob pattern (e.g. `workflow_dispatch.*`).
    #[arg(long)]
    on: String,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    #[command(flatten)]
    common: CommonWaitFlags,
}

#[derive(Debug, Args)]
struct WatchArgs {
    /// Target repository slug (`owner/repo`). Defaults to `git remote get-url origin`.
    #[arg(long)]
    repo: Option<String>,
    /// Comma-separated list of pull request numbers to filter events.
    #[arg(long, value_delimiter = ',')]
    prs: Vec<u64>,
    /// Digest Window duration (`1m..=30m`, explicit unit suffix required).
    #[arg(long, default_value = "5m")]
    window: String,
    /// Deliver bursts after `--settle` instead of waiting for a full Digest Window.
    #[arg(long)]
    realtime: bool,
    /// Settle Window duration after the first event in `--realtime` mode (`0s..=3600s`).
    #[arg(long, default_value = "3s")]
    settle: String,
    /// Print one non-empty digest batch and exit 0 (cannot combine with `--stream`).
    #[arg(long)]
    exit_on_batch: bool,
    /// Keep the watch open and emit each digest batch until interrupted or `--timeout` expires.
    #[arg(long)]
    stream: bool,
    /// Append emitted digest batches as JSONL to a non-symlink 0600 file.
    #[arg(long)]
    inbox_file: Option<String>,
    /// Ignore events at or before the specified Sequence Cursor (`seq_<n>`).
    #[arg(long)]
    since: Option<String>,
    /// Suppress non-urgent events during Quiet Hours (`"HH:MM-HH:MM TZ"`).
    #[arg(long)]
    quiet_hours: Option<String>,
    /// Immediately flush events matching this event key or glob pattern (repeatable).
    #[arg(long)]
    urgent_on: Vec<String>,
    /// Suppress events triggered by the authenticated GitHub user.
    #[arg(long)]
    ignore_self: bool,
    /// Suppress events where `actorIsBot` is true.
    #[arg(long)]
    ignore_bots: bool,
    /// Cap wake frequency per hour to protect inference budgets.
    #[arg(long)]
    max_wakes_per_hour: Option<u32>,
    /// Optional maximum watch duration (`1s..=72h`, explicit unit suffix required).
    #[arg(long)]
    timeout: Option<String>,
    /// Emit structured JSON digest batches and verdicts on stdout.
    #[arg(long)]
    json: bool,
    /// Emit diagnostic progress messages on stderr while keeping stdout quiet.
    #[arg(long)]
    progress: bool,
    /// Bypass the Local Multiplexer daemon and connect directly to the Gateway.
    #[arg(long)]
    no_mux: bool,
}

#[derive(Debug, Args)]
struct MuxArgs {
    #[command(subcommand)]
    action: MuxAction,
}

#[derive(Debug, Subcommand)]
enum MuxAction {
    /// Start the Local Multiplexer daemon in the foreground.
    Start,
    /// Request graceful shutdown of the running Local Multiplexer daemon.
    Stop,
    /// Report Local Multiplexer daemon status and connection counters.
    Status {
        /// Emit structured JSON status output on stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct SetupArgs {
    /// Gateway base URL override (required with `--self-hosted` unless `WFG_GATEWAY_URL` is set).
    #[arg(long)]
    gateway_url: Option<String>,
    /// Configure against a self-hosted Gateway deployment (Official App Relay by default).
    #[arg(long)]
    self_hosted: bool,
    /// Configure a self-hosted Sovereign App instead of Official App Relay (requires `--self-hosted`).
    #[arg(long)]
    own_app: bool,
    /// Print the minimal read-only GitHub App Manifest JSON for `--self-hosted --own-app` and exit 0.
    #[arg(long)]
    print_manifest: bool,
    /// Disable interactive Device Flow prompts (requires `--api-key-stdin`).
    #[arg(long)]
    non_interactive: bool,
    /// Read an existing `wfg_` Machine Key from stdin instead of running Device Flow.
    #[arg(long)]
    api_key_stdin: bool,
    /// Skip installing the embedded `SKILL.md` into agent skill directories.
    #[arg(long)]
    skip_skill_install: bool,
    /// Emit structured JSON setup output or errors on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Emit structured JSON health check output on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    /// Also delete local credentials and remove empty config and skill directories.
    #[arg(long)]
    purge: bool,
}

fn parse_pr_mode(raw: &str) -> Result<PrMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ready" => Ok(PrMode::Ready),
        "ci" => Ok(PrMode::Ci),
        "quiet" => Ok(PrMode::Quiet),
        "review" => Ok(PrMode::Review),
        "comment" => Ok(PrMode::Comment),
        "label" => Ok(PrMode::Label),
        "queue" => Ok(PrMode::Queue),
        "closed" => Ok(PrMode::Closed),
        other => Err(format!(
            "unknown pr mode '{other}' (expected ready|ci|quiet|review|comment|label|queue|closed|explain)"
        )),
    }
}

fn parse_quiet_reqs(raw_items: &[String]) -> Result<Vec<QuietReq>, String> {
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let req = parse_quiet_req(raw).map_err(|e| e.to_string())?;
        if out
            .iter()
            .any(|existing: &QuietReq| existing.stream == req.stream)
        {
            return Err(format!(
                "duplicate --quiet stream '{}'",
                req.stream.as_str()
            ));
        }
        out.push(req);
    }
    if out.len() > 4 {
        return Err("too many --quiet entries (maximum is 4)".to_owned());
    }
    Ok(out)
}

fn is_pr_explain_invocation(args: &PrArgs) -> bool {
    match args.positionals.as_slice() {
        [first] => first.trim().eq_ignore_ascii_case("explain"),
        [_, second] => second.trim().eq_ignore_ascii_case("explain"),
        _ => false,
    }
}

fn build_explain_args_from_pr(args: &PrArgs) -> Result<ExplainArgs, String> {
    if !args.prs.is_empty() || args.prs_file.is_some() {
        return Err("`wfg pr explain` accepts at most one PR number".to_owned());
    }
    if args.follow_head
        || args.fail_fast
        || args.allow_threads
        || args.reviewer.is_some()
        || args.marker.is_some()
        || args.since.is_some()
        || !args.exclude_author.is_empty()
        || !args.added.is_empty()
        || !args.removed.is_empty()
        || !args.await_check.is_empty()
        || matches!(args.until, UntilArg::Complete)
        || args.dry_run
        || args.repo_root.is_some()
        || args.common.no_mux
        || args.common.progress
    {
        return Err(
            "`wfg pr <n> explain` only supports --repo, --head, --ignore, --quiet, and --json"
                .to_owned(),
        );
    }
    let pr = match args.positionals.as_slice() {
        [_] => None,
        [first, _] => {
            let num: u64 = first
                .parse()
                .map_err(|_| format!("invalid PR number '{first}'"))?;
            if num == 0 {
                return Err("PR number must be positive".to_owned());
            }
            Some(num)
        }
        _ => return Err("too many positional arguments for `wfg pr explain`".to_owned()),
    };
    Ok(ExplainArgs {
        repo: args.common.repo.clone(),
        pr,
        head: args.head.clone(),
        ignore: args.ignore.clone(),
        quiet: args.quiet.clone(),
        json: args.common.json,
    })
}

fn parse_prs_file(path: &str) -> Result<Vec<u64>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read --prs-file '{path}': {e}"))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        for tok in stripped.split([',', ' ', '\t']) {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            let num: u64 = trimmed
                .parse()
                .map_err(|_| format!("invalid PR number '{trimmed}' in {path}"))?;
            if num == 0 {
                return Err(format!("invalid PR number '0' in {path}"));
            }
            out.push(num);
        }
    }
    Ok(out)
}

fn resolve_repo(explicit: Option<&str>) -> Result<String, String> {
    match explicit {
        Some(raw) => validate_repo_slug(raw).map_err(|e| e.to_string()),
        None => detect_repo_from_git(),
    }
}

const MAX_PR_NUMBERS: usize = 64;
const MAX_URGENT_ON_RULES: usize = 16;
const MAX_WAKES_PER_HOUR: u32 = 3600;
const MAX_STDIN_API_KEY_BYTES: usize = 4096;

fn dedup_preserve_order(items: Vec<u64>) -> Vec<u64> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn validate_strict_manifest_origin(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("--print-manifest requires a valid HTTPS origin".to_owned());
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err(
            "--print-manifest --gateway-url must not contain credentials, query strings, fragments, or backslashes"
                .to_owned(),
        );
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let Some((scheme, host)) = trimmed.split_once("://") else {
        return Err("--print-manifest --gateway-url must use https://".to_owned());
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("--print-manifest --gateway-url must use https://".to_owned());
    }
    if host.is_empty() || host.contains('/') || host.contains(':') {
        return Err(
            "--print-manifest --gateway-url must be a bare https://<host> origin with no path or custom port"
                .to_owned(),
        );
    }
    let normalized = format!("https://{}", host.to_ascii_lowercase());
    validate_gateway_url(&normalized).map_err(|e| e.to_string())
}

fn validate_optional_cursor(since: &Option<String>) -> Result<(), String> {
    if let Some(raw) = since {
        let _ = parse_cursor(raw).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn build_composite_spec(
    expression: &str,
    default_pr: Option<u64>,
    head: Option<String>,
    follow_head: bool,
    since: Option<String>,
    timeout_raw: &str,
    repo: String,
) -> Result<WaitSpec, String> {
    if default_pr == Some(0) {
        return Err("PR number must be positive".to_owned());
    }
    if let Some(ref sha) = head
        && sha.trim().is_empty()
    {
        return Err("--head must not be empty".to_owned());
    }
    let timeout_secs = parse_timeout_secs(timeout_raw).map_err(|e| e.to_string())?;
    let since_seq = match &since {
        Some(raw) => Some(parse_cursor(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    let composite = wfg_proto::expr::compile_composite_target(
        expression,
        wfg_proto::expr::CompileOptions {
            default_pr_number: default_pr,
            head_sha: head.clone(),
            follow_head,
            since_seq,
            label: default_pr.map(|n| format!("pr#{n}:expr")),
        },
    )
    .map_err(|e| e.to_string())?;
    let pr_numbers = composite.referenced_prs();
    if head.is_some() && default_pr.is_none() && pr_numbers.len() > 1 {
        return Err(
            "--head is ambiguous on multi-PR expressions without --pr; pin a single PR expression or pass --pr <n>"
                .to_owned(),
        );
    }
    Ok(WaitSpec {
        target: WaitTarget::Composite,
        repo,
        pr_numbers,
        head,
        follow_head,
        timeout_secs,
        since,
        composite: Some(Box::new(composite)),
        ..WaitSpec::default()
    })
}

fn reject_incompatible_pr_expr_flags(args: &PrArgs) -> Result<(), String> {
    let mut bad: Vec<&str> = Vec::new();
    if !args.prs.is_empty() {
        bad.push("--prs");
    }
    if args.prs_file.is_some() {
        bad.push("--prs-file");
    }
    if !args.ignore.is_empty() {
        bad.push("--ignore");
    }
    if !args.await_check.is_empty() {
        bad.push("--await-check");
    }
    if args.fail_fast {
        bad.push("--fail-fast");
    }
    if args.allow_threads {
        bad.push("--allow-threads");
    }
    if !args.quiet.is_empty() {
        bad.push("--quiet");
    }
    if args.reviewer.is_some() {
        bad.push("--reviewer");
    }
    if args.marker.is_some() {
        bad.push("--marker");
    }
    if !args.exclude_author.is_empty() {
        bad.push("--exclude-author");
    }
    if !args.added.is_empty() {
        bad.push("--added");
    }
    if !args.removed.is_empty() {
        bad.push("--removed");
    }
    if matches!(args.until, UntilArg::Complete) {
        bad.push("--until complete");
    }
    if args.cancel_grace != "90s" {
        bad.push("--cancel-grace");
    }
    if !bad.is_empty() {
        return Err(format!(
            "flag(s) {} cannot be combined with a composite expression; encode them inside the expression instead",
            bad.join(", ")
        ));
    }
    Ok(())
}

fn should_parse_pr_second_as_expr(raw: &str) -> bool {
    raw.chars().any(|c| c.is_ascii_whitespace())
        || raw.contains('(')
        || matches!(
            raw.to_ascii_lowercase().as_str(),
            "draft" | "mergeable" | "merged" | "enqueue" | "wake"
        )
}

fn build_pr_spec(args: &PrArgs, repo: String) -> Result<WaitSpec, String> {
    if args.prs.contains(&0) {
        return Err("PR number must be positive".to_owned());
    }
    let mut pr_numbers = args.prs.clone();
    if let Some(path) = &args.prs_file {
        pr_numbers.extend(parse_prs_file(path)?);
    }
    let mut mode = PrMode::Ready;
    match args.positionals.as_slice() {
        [] => {}
        [first] => {
            if let Ok(num) = first.parse::<u64>() {
                if num == 0 {
                    return Err("PR number must be positive".to_owned());
                }
                pr_numbers.push(num);
            } else {
                mode = parse_pr_mode(first)?;
            }
        }
        [first, second] => {
            let num: u64 = first
                .parse()
                .map_err(|_| format!("invalid PR number '{first}'"))?;
            if num == 0 {
                return Err("PR number must be positive".to_owned());
            }
            if let Ok(parsed_mode) = parse_pr_mode(second) {
                pr_numbers.push(num);
                mode = parsed_mode;
            } else if should_parse_pr_second_as_expr(second) {
                reject_incompatible_pr_expr_flags(args)?;
                return build_composite_spec(
                    second,
                    Some(num),
                    args.head.clone(),
                    args.follow_head,
                    args.since.clone(),
                    &args.common.timeout,
                    repo,
                );
            } else {
                return Err(parse_pr_mode(second).expect_err("already failed"));
            }
        }
        [first, second, third] if second.eq_ignore_ascii_case("chain") => {
            let num: u64 = first
                .parse()
                .map_err(|_| format!("invalid PR number '{first}'"))?;
            if num == 0 {
                return Err("PR number must be positive".to_owned());
            }
            reject_incompatible_pr_expr_flags(args)?;
            return build_composite_spec(
                third,
                Some(num),
                args.head.clone(),
                args.follow_head,
                args.since.clone(),
                &args.common.timeout,
                repo,
            );
        }
        _ => return Err("too many positional arguments for `wfg pr`".to_owned()),
    }
    if pr_numbers.is_empty() {
        return Err("specify a PR number, --prs, or --prs-file".to_owned());
    }
    let pr_numbers = dedup_preserve_order(pr_numbers);
    if pr_numbers.len() > MAX_PR_NUMBERS {
        return Err(format!(
            "too many PR numbers ({}; maximum is {MAX_PR_NUMBERS})",
            pr_numbers.len()
        ));
    }
    let timeout_secs = parse_timeout_secs(&args.common.timeout).map_err(|e| e.to_string())?;
    let cancel_grace_secs = parse_settle_secs(&args.cancel_grace).map_err(|e| e.to_string())?;
    validate_optional_cursor(&args.since)?;
    let mut quiet = parse_quiet_reqs(&args.quiet)?;
    if !quiet.is_empty() && !matches!(mode, PrMode::Ready | PrMode::Ci | PrMode::Quiet) {
        return Err("--quiet is only supported with `ready`, `ci`, or `quiet`".to_owned());
    }
    if matches!(mode, PrMode::Quiet) && quiet.is_empty() {
        quiet.push(QuietReq {
            stream: QuietStream::Review,
            seconds: 120,
        });
    }

    Ok(WaitSpec {
        target: WaitTarget::Pr(mode),
        repo,
        pr_numbers,
        head: args.head.clone(),
        follow_head: args.follow_head,
        timeout_secs,
        until: match args.until {
            UntilArg::Green => CiUntil::Green,
            UntilArg::Complete => CiUntil::Complete,
        },
        fail_fast: args.fail_fast,
        ignore: args.ignore.clone(),
        await_check: args.await_check.clone(),
        allow_threads: args.allow_threads,
        reviewer: args.reviewer.clone(),
        marker: args.marker.clone(),
        since: args.since.clone(),
        exclude_author: args.exclude_author.clone(),
        added: args.added.clone(),
        removed: args.removed.clone(),
        cancel_grace_secs,
        quiet,
        ..WaitSpec::default()
    })
}

fn build_run_spec(args: &RunArgs, repo: String) -> Result<WaitSpec, String> {
    if args.run_id == Some(0) {
        return Err("run ID must be positive".to_owned());
    }
    if args.attempt == Some(0) {
        return Err("--attempt must be positive".to_owned());
    }
    if args.run_id.is_none()
        && args.workflow.is_none()
        && args.sha.is_none()
        && args.branch.is_none()
    {
        return Err("specify a run ID or at least one of --workflow, --sha, --branch".to_owned());
    }
    let timeout_secs = parse_timeout_secs(&args.common.timeout).map_err(|e| e.to_string())?;
    Ok(WaitSpec {
        target: WaitTarget::Run,
        repo,
        run_id: args.run_id,
        workflow: args.workflow.clone(),
        sha: args.sha.clone(),
        branch: args.branch.clone(),
        attempt: args.attempt,
        timeout_secs,
        ..WaitSpec::default()
    })
}

fn build_issue_spec(args: &IssueArgs, repo: String) -> Result<WaitSpec, String> {
    if args.number == 0 {
        return Err("issue number must be positive".to_owned());
    }
    let timeout_secs = parse_timeout_secs(&args.common.timeout).map_err(|e| e.to_string())?;
    validate_optional_cursor(&args.since)?;
    let mode = match args.on {
        IssueOnArg::Comment => IssueEventMode::Comment,
        IssueOnArg::Label => {
            if args.added.is_empty() && args.removed.is_empty() {
                return Err("wfg issue --on label requires --added or --removed".to_owned());
            }
            if !args.added.is_empty() && !args.removed.is_empty() {
                return Err(
                    "cannot combine --added and --removed on wfg issue --on label".to_owned(),
                );
            }
            IssueEventMode::Label
        }
        IssueOnArg::Closed => IssueEventMode::Closed,
        IssueOnArg::Assigned => IssueEventMode::Assigned,
    };
    Ok(WaitSpec {
        target: WaitTarget::Issue(mode),
        repo,
        issue_number: Some(args.number),
        since: args.since.clone(),
        exclude_author: args.exclude_author.clone(),
        added: args.added.clone(),
        removed: args.removed.clone(),
        timeout_secs,
        ..WaitSpec::default()
    })
}

fn build_watch_spec(args: &WatchArgs, repo: String) -> Result<WatchSpec, String> {
    if args.stream && args.exit_on_batch {
        return Err("--stream and --exit-on-batch cannot be used together".to_owned());
    }
    if args.prs.contains(&0) {
        return Err("PR number must be positive".to_owned());
    }
    let prs = dedup_preserve_order(args.prs.clone());
    if prs.len() > MAX_PR_NUMBERS {
        return Err(format!(
            "too many PR numbers ({}; maximum is {MAX_PR_NUMBERS})",
            prs.len()
        ));
    }
    if args.urgent_on.len() > MAX_URGENT_ON_RULES {
        return Err(format!(
            "too many --urgent-on patterns ({}; maximum is {MAX_URGENT_ON_RULES})",
            args.urgent_on.len()
        ));
    }
    if args.max_wakes_per_hour == Some(0) {
        return Err("--max-wakes-per-hour must be positive".to_owned());
    }
    if let Some(max_wakes) = args.max_wakes_per_hour
        && max_wakes > MAX_WAKES_PER_HOUR
    {
        return Err(format!(
            "--max-wakes-per-hour must be <= {MAX_WAKES_PER_HOUR}"
        ));
    }
    let window_secs = parse_window_secs(&args.window).map_err(|e| e.to_string())?;
    let settle_secs = parse_settle_secs(&args.settle).map_err(|e| e.to_string())?;
    let timeout_secs = match &args.timeout {
        Some(raw) => Some(parse_timeout_secs(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    validate_optional_cursor(&args.since)?;
    if let Some(qh) = &args.quiet_hours {
        let _ = parse_quiet_hours(qh).map_err(|e| e.to_string())?;
    }
    if let Some(inbox) = &args.inbox_file {
        let _ = check_not_symlink_target(Path::new(inbox)).map_err(|e| e.to_string())?;
    }
    Ok(WatchSpec {
        repo,
        prs,
        window_secs,
        realtime: args.realtime,
        settle_secs,
        exit_on_batch: args.exit_on_batch || !args.stream,
        since: args.since.clone(),
        quiet_hours: args.quiet_hours.clone(),
        urgent_on: args.urgent_on.clone(),
        ignore_self: args.ignore_self,
        ignore_self_login: None,
        ignore_bots: args.ignore_bots,
        max_wakes_per_hour: args.max_wakes_per_hour,
        timeout_secs,
    })
}

fn verdict_for_error_code(code: u8) -> Verdict {
    match code {
        2 => Verdict::UsageError,
        3 => Verdict::Conflicting,
        4 => Verdict::Timeout,
        5 => Verdict::Superseded,
        _ => Verdict::Unavailable,
    }
}

fn emit_verdict(out: &VerdictOutput, json: bool) -> u8 {
    if json {
        if let Ok(line) = serde_json::to_string(out) {
            println!("{line}");
        }
    } else {
        println!("{}", out.summary_line());
    }
    out.exit_code
}

fn emit_usage_error(repo: &str, target: &str, msg: String, json: bool) -> ProcessExitCode {
    if json {
        let out = VerdictOutput::simple(Verdict::UsageError, repo, target, Some(msg));
        return ProcessExitCode::from(emit_verdict(&out, true));
    }
    eprintln!("error: {msg}");
    ProcessExitCode::from(ExitCode::UsageError.as_u8())
}

fn emit_setup_error(json: bool, code: ExitCode, msg: &str) -> ProcessExitCode {
    if json {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct SetupError<'a> {
            status: &'static str,
            exit_code: u8,
            error: &'a str,
        }
        if let Ok(line) = serde_json::to_string(&SetupError {
            status: "error",
            exit_code: code.as_u8(),
            error: msg,
        }) {
            println!("{line}");
        }
    } else {
        eprintln!("error: {msg}");
    }
    ProcessExitCode::from(code.as_u8())
}

fn build_sovereign_manifest_json(gateway_url: &str) -> serde_json::Value {
    let origin = gateway_url.trim_end_matches('/');
    serde_json::json!({
        "name": "wait-for-git Sovereign",
        "url": origin,
        "description": "Read-only webhook delivery for wait-for-git (wfg)",
        "public": false,
        "redirect_url": format!("{origin}/v1/auth/github/callback"),
        "hook_attributes": {
            "url": format!("{origin}/webhooks/github"),
            "active": true
        },
        "default_permissions": {
            "actions": "read",
            "checks": "read",
            "deployments": "read",
            "issues": "read",
            "merge_queues": "read",
            "metadata": "read",
            "pull_requests": "read",
            "repository_advisories": "read",
            "statuses": "read"
        },
        "default_events": [
            "check_run",
            "check_suite",
            "status",
            "pull_request",
            "pull_request_review",
            "pull_request_review_comment",
            "pull_request_review_thread",
            "issues",
            "issue_comment",
            "workflow_run",
            "deployment_status",
            "deployment_protection_rule",
            "merge_group",
            "repository_advisory"
        ]
    })
}

fn handle_streamed_response(
    resp: MuxResponse,
    repo: &str,
    target: &str,
    json: bool,
    inbox_file: Option<&str>,
    batches_written: &Cell<u64>,
) -> u8 {
    match resp {
        MuxResponse::Verdict(v) => emit_verdict(&v, json),
        MuxResponse::Digest(batch) => {
            if let Some(path) = inbox_file {
                let encoded = match serde_json::to_string(&batch) {
                    Ok(s) => format!("{s}\n"),
                    Err(e) => {
                        let out = VerdictOutput::simple(
                            Verdict::Unavailable,
                            repo,
                            target,
                            Some(format!("error serializing digest batch: {e}")),
                        );
                        if json {
                            return emit_verdict(&out, true);
                        }
                        eprintln!("error serializing digest batch: {e}");
                        return ExitCode::Unavailable.as_u8();
                    }
                };
                if let Err(err) = append_file_0600(Path::new(path), encoded.as_bytes()) {
                    let out = VerdictOutput::simple(
                        Verdict::Unavailable,
                        repo,
                        target,
                        Some(format!("error writing inbox file '{path}': {err}")),
                    );
                    if json {
                        return emit_verdict(&out, true);
                    }
                    eprintln!("error writing inbox file '{path}': {err}");
                    return ExitCode::Unavailable.as_u8();
                }
                batches_written.set(batches_written.get().saturating_add(1));
                return ExitCode::Match.as_u8();
            }
            batches_written.set(batches_written.get().saturating_add(1));
            if json {
                if let Ok(line) = serde_json::to_string(&batch) {
                    println!("{line}");
                }
            } else {
                println!("{}", batch.summary_line());
            }
            ExitCode::Match.as_u8()
        }
        MuxResponse::Error { code, message } => {
            let clamped = code.min(6);
            let mut out =
                VerdictOutput::simple(verdict_for_error_code(clamped), repo, target, Some(message));
            out.exit_code = clamped;
            emit_verdict(&out, json)
        }
        MuxResponse::ShuttingDown => {
            let out = VerdictOutput::simple(
                Verdict::Unavailable,
                repo,
                target,
                Some("local multiplexer shutting down".to_owned()),
            );
            emit_verdict(&out, json)
        }
        other => {
            let out = VerdictOutput::simple(
                Verdict::Unavailable,
                repo,
                target,
                Some(format!("unexpected mux response: {other:?}")),
            );
            emit_verdict(&out, json)
        }
    }
}

fn execute_subscription(
    paths: &HostPaths,
    mut subscription: SubscriptionSpec,
    since: Option<String>,
    no_mux: bool,
    progress: bool,
    json: bool,
    inbox_file: Option<&str>,
) -> ProcessExitCode {
    let has_env_key = std::env::var("WFG_API_KEY")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if let SubscriptionSpec::Watch(ref mut watch) = subscription
        && watch.ignore_self
        && watch.ignore_self_login.is_none()
        && !has_env_key
    {
        watch.ignore_self_login = load_credentials_file(paths).ok().and_then(|c| c.login);
    }

    let repo = subscription.repo().to_owned();
    let target = match &subscription {
        SubscriptionSpec::Wait(w) => w.target_label(),
        SubscriptionSpec::Watch(_) => "watch".to_owned(),
    };
    let is_streaming_inbox = inbox_file.is_some()
        && matches!(&subscription, SubscriptionSpec::Watch(w) if !w.exit_on_batch);

    let (api_key, gateway_url) = match load_runtime_credentials(paths) {
        Ok(pair) => pair,
        Err(msg) => {
            let out = VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(msg));
            return ProcessExitCode::from(emit_verdict(&out, json));
        }
    };

    if progress {
        eprintln!("wfg: waiting on {repo} ({target}) via {gateway_url}");
    }

    let connector =
        match GatewayConnector::new(&gateway_url, api_key.as_str(), Duration::from_secs(10)) {
            Ok(c) => Arc::new(c),
            Err(err) => {
                let out = VerdictOutput::simple(
                    Verdict::Unavailable,
                    repo,
                    target,
                    Some(err.to_string()),
                );
                return ProcessExitCode::from(emit_verdict(&out, json));
            }
        };

    let sock = default_socket_path();
    let batches_written = Cell::new(0u64);
    let last_code = Cell::new(ExitCode::Match.as_u8());
    let saw_verdict = Cell::new(false);

    let exit_opt = subscribe_with_fallback_streaming(
        &sock,
        subscription,
        since,
        no_mux,
        connector,
        MuxConfig::default(),
        |resp| {
            if is_streaming_inbox
                && batches_written.get() > 0
                && matches!(
                    &resp,
                    MuxResponse::Verdict(v) if v.verdict == Verdict::Timeout
                )
            {
                last_code.set(ExitCode::Match.as_u8());
                return;
            }
            if is_streaming_inbox
                && batches_written.get() > 0
                && matches!(&resp, MuxResponse::ShuttingDown)
            {
                last_code.set(ExitCode::Match.as_u8());
                return;
            }
            if matches!(resp, MuxResponse::Verdict(_) | MuxResponse::Error { .. }) {
                saw_verdict.set(true);
            }
            let code =
                handle_streamed_response(resp, &repo, &target, json, inbox_file, &batches_written);
            last_code.set(code);
        },
    );

    // When --inbox-file suppressed per-batch stdout, emit one final summary on exit.
    if let Some(path) = inbox_file
        && !saw_verdict.get()
        && last_code.get() == ExitCode::Match.as_u8()
    {
        let out = VerdictOutput::simple(
            Verdict::BatchReady,
            &repo,
            &target,
            Some(format!(
                "{} batch(es) written to {path}",
                batches_written.get()
            )),
        );
        emit_verdict(&out, json);
    }

    let final_code = if last_code.get() != 0 {
        last_code.get()
    } else if is_streaming_inbox && batches_written.get() > 0 && exit_opt == Some(ExitCode::Timeout)
    {
        ExitCode::Match.as_u8()
    } else {
        exit_opt.map_or(ExitCode::Match.as_u8(), ExitCode::as_u8)
    };
    ProcessExitCode::from(final_code)
}

fn run_setup(args: SetupArgs, paths: &HostPaths) -> ProcessExitCode {
    if args.own_app && !args.self_hosted {
        return emit_setup_error(
            args.json,
            ExitCode::UsageError,
            "--own-app requires --self-hosted",
        );
    }
    if args.print_manifest && (!args.self_hosted || !args.own_app) {
        return emit_setup_error(
            args.json,
            ExitCode::UsageError,
            "--print-manifest requires --self-hosted and --own-app",
        );
    }

    let env_gateway_url = std::env::var("WFG_GATEWAY_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let raw_gateway_url = if args.self_hosted {
        match args.gateway_url.clone().or(env_gateway_url) {
            Some(u) => u,
            None => {
                return emit_setup_error(
                    args.json,
                    ExitCode::UsageError,
                    "--self-hosted requires --gateway-url https://<your-gateway-domain>",
                );
            }
        }
    } else {
        args.gateway_url
            .clone()
            .or(env_gateway_url)
            .unwrap_or_else(|| DEFAULT_GATEWAY_URL.to_owned())
    };
    let gateway_url = match validate_gateway_url(&raw_gateway_url) {
        Ok(u) => u,
        Err(err) => {
            return emit_setup_error(args.json, ExitCode::UsageError, &err.to_string());
        }
    };

    if args.print_manifest {
        let origin = match validate_strict_manifest_origin(&raw_gateway_url) {
            Ok(o) => o,
            Err(msg) => return emit_setup_error(args.json, ExitCode::UsageError, &msg),
        };
        let manifest = build_sovereign_manifest_json(&origin);
        if let Ok(text) = serde_json::to_string_pretty(&manifest) {
            println!("{text}");
        }
        return ProcessExitCode::from(ExitCode::Match.as_u8());
    }

    let scro = detect_scro(paths);

    if args.self_hosted && args.own_app {
        eprintln!(
            "Sovereign App mode:\n  1. Open https://waitforgit.dev/console/#sovereign-manifest for the 2-click manifest flow (or run `wfg setup --self-hosted --own-app --gateway-url {gateway_url} --print-manifest`).\n  2. GitHub will register your private read-only App with hook_attributes.url: {gateway_url}/webhooks/github and redirect_url: {gateway_url}/v1/auth/github/callback.\n  3. Guide: https://waitforgit.dev/docs/self-hosting/"
        );
    } else if args.self_hosted {
        eprintln!(
            "Official App Relay mode:\n  1. Verify your Gateway domain via POST {gateway_url}/v1/relay/verify.\n  2. Guide: https://waitforgit.dev/docs/self-hosting/"
        );
    }

    let (api_key, key_id, login) = if args.api_key_stdin {
        let mut raw = Zeroizing::new(Vec::new());
        if let Err(e) = io::stdin()
            .take((MAX_STDIN_API_KEY_BYTES + 1) as u64)
            .read_to_end(&mut raw)
        {
            return emit_setup_error(
                args.json,
                ExitCode::UsageError,
                &format!("reading API key from stdin: {e}"),
            );
        }
        if raw.len() > MAX_STDIN_API_KEY_BYTES {
            return emit_setup_error(
                args.json,
                ExitCode::UsageError,
                "Machine Key input on stdin exceeds 4096 bytes",
            );
        }
        let text = match String::from_utf8(std::mem::take(&mut *raw)) {
            Ok(s) => Zeroizing::new(s),
            Err(_) => {
                return emit_setup_error(
                    args.json,
                    ExitCode::UsageError,
                    "Machine Key input on stdin must be valid UTF-8",
                );
            }
        };
        let trimmed = Zeroizing::new(text.trim().to_owned());
        if trimmed.is_empty() {
            return emit_setup_error(
                args.json,
                ExitCode::UsageError,
                "no Machine Key provided on stdin",
            );
        }
        if let Err(err) = validate_machine_key(&trimmed) {
            return emit_setup_error(args.json, ExitCode::UsageError, &err.to_string());
        }
        (trimmed, None, None)
    } else if args.non_interactive {
        return emit_setup_error(
            args.json,
            ExitCode::UsageError,
            "--non-interactive requires --api-key-stdin",
        );
    } else {
        let client_id = std::env::var("WFG_GITHUB_CLIENT_ID")
            .unwrap_or_else(|_| DEFAULT_GITHUB_CLIENT_ID.to_owned());
        let oauth_base_url = std::env::var("WFG_GITHUB_OAUTH_BASE_URL").ok();
        let client = HttpAuthFlowClient {
            timeout: Duration::from_secs(15),
            oauth_base_url,
        };
        match run_device_flow_exchange(
            &client,
            &gateway_url,
            &client_id,
            |code| {
                eprintln!(
                    "Open {} and enter code: {}\nZero repository code (contents) access requested.",
                    code.verification_uri, code.user_code
                );
            },
            default_sleep,
        ) {
            Ok(resp) => {
                let key_id = resp.effective_key_id();
                let login = resp.effective_login();
                (Zeroizing::new(resp.token), key_id, login)
            }
            Err(msg) => {
                return emit_setup_error(args.json, ExitCode::Unavailable, &msg);
            }
        }
    };

    let mode = if args.self_hosted && args.own_app {
        "sovereign_app"
    } else if args.self_hosted {
        "official_app_relay"
    } else {
        "hosted"
    };

    let creds = Credentials {
        api_key: api_key.as_str().to_owned(),
        gateway_url: gateway_url.clone(),
        key_id,
        login,
        mode: Some(mode.to_owned()),
    };
    if let Err(err) = save_credentials_file(paths, &creds) {
        return emit_setup_error(
            args.json,
            ExitCode::Unavailable,
            &format!("saving credentials: {err}"),
        );
    }

    let skills = if args.skip_skill_install {
        Vec::new()
    } else {
        install_skill_files(paths)
    };

    let skill_warning = skills
        .iter()
        .any(|s| matches!(s.state, SkillState::Symlinked | SkillState::Error(_)));

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SetupSummary<'a> {
        status: &'static str,
        gateway_url: &'a str,
        mode: &'a str,
        credentials_path: String,
        scro_detected: bool,
        skills: Vec<config::SkillInstallOutcome>,
    }

    let summary = SetupSummary {
        status: if skill_warning {
            "ok_with_warnings"
        } else {
            "ok"
        },
        gateway_url: &gateway_url,
        mode,
        credentials_path: paths.credentials_path.display().to_string(),
        scro_detected: scro.detected,
        skills,
    };

    if scro.detected {
        eprintln!(
            "scro detected: store WFG_API_KEY in the scro vault and run `scro run -- wfg ...` (WFG_API_KEY takes precedence over credentials.json)."
        );
    }
    if skill_warning {
        eprintln!("warning: one or more SKILL.md targets were skipped (symlink or error).");
    }

    if args.json {
        if let Ok(line) = serde_json::to_string(&summary) {
            println!("{line}");
        }
    } else {
        println!(
            "SETUP_OK gateway={} mode={} scroDetected={} creds={}",
            summary.gateway_url, summary.mode, summary.scro_detected, summary.credentials_path
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            let upper = b"0123456789ABCDEF";
            out.push(upper[(byte >> 4) as usize] as char);
            out.push(upper[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn normalize_http_gateway_base(gateway_url: &str) -> String {
    let trimmed = gateway_url.trim_end_matches('/');
    let without_connect = trimmed
        .strip_suffix("/v1/connect")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if let Some((scheme, rest)) = without_connect.split_once("://") {
        if scheme.eq_ignore_ascii_case("wss") {
            return format!("https://{rest}");
        }
        if scheme.eq_ignore_ascii_case("ws") {
            return format!("http://{rest}");
        }
    }
    without_connect.to_owned()
}

fn build_explain_url(
    gateway_url: &str,
    repo: &str,
    pr: Option<u64>,
    head: Option<&str>,
    ignore: &[String],
    quiet: Option<&QuietReq>,
) -> String {
    let base = normalize_http_gateway_base(gateway_url);
    let mut params = vec![format!("repo={}", percent_encode_query_component(repo))];
    if let Some(pr_num) = pr {
        params.push(format!("pr={pr_num}"));
    }
    if let Some(sha) = head {
        params.push(format!("head={}", percent_encode_query_component(sha)));
    }
    for pat in ignore {
        params.push(format!("ignore={}", percent_encode_query_component(pat)));
    }
    if let Some(req) = quiet {
        params.push(format!("quiet_stream={}", req.stream.as_str()));
        params.push(format!("quiet_seconds={}", req.seconds));
    }
    format!("{base}/v1/state?{}", params.join("&"))
}

fn format_explain_human(body: &serde_json::Value) -> String {
    let repo = body.get("repo").and_then(|v| v.as_str()).unwrap_or("");
    let cursor = body.get("cursor").and_then(|v| v.as_str()).unwrap_or("");
    let mut lines = Vec::new();
    if let Some(pr) = body.get("pr").and_then(|v| v.as_object()) {
        let number = pr.get("number").and_then(|v| v.as_u64()).unwrap_or(0);
        let verdict = pr
            .get("evaluatedVerdict")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let reason = pr.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let state = pr
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let draft = pr.get("draft").and_then(|v| v.as_bool()).unwrap_or(false);
        let merged = pr.get("merged").and_then(|v| v.as_bool()).unwrap_or(false);
        let head_sha = pr.get("headSha").and_then(|v| v.as_str()).unwrap_or("");
        let mergeable = pr
            .get("mergeable")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let threads = pr
            .get("unresolvedThreads")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let seeded = body
            .get("seeded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        lines.push(format!(
            "PR {repo}#{number} verdict={verdict} reason={reason}"
        ));
        let mut meta = vec![
            format!("state={state}"),
            format!("draft={draft}"),
            format!("merged={merged}"),
            format!("mergeable={mergeable}"),
            format!("threads={threads}"),
            format!("seeded={seeded}"),
            format!("cursor={cursor}"),
        ];
        if !head_sha.is_empty() {
            let short: String = head_sha.chars().take(7).collect();
            meta.insert(3, format!("head={short}"));
        }
        lines.push(format!("  {}", meta.join(" ")));
        if let Some(latest) = pr.get("latestActivityAt").and_then(|v| v.as_str()) {
            lines.push(format!("  latestActivityAt={latest}"));
        }
        if let Some(pending) = pr.get("pendingChecks").and_then(|v| v.as_array()) {
            let names: Vec<&str> = pending.iter().filter_map(|v| v.as_str()).collect();
            if !names.is_empty() {
                lines.push(format!("  pendingChecks={}", names.join(",")));
            }
        }
        if let Some(failing) = pr.get("failingChecks").and_then(|v| v.as_array()) {
            let names: Vec<&str> = failing.iter().filter_map(|v| v.as_str()).collect();
            if !names.is_empty() {
                lines.push(format!("  failingChecks={}", names.join(",")));
            }
        }
        if let Some(hints) = pr.get("failureHints").and_then(|v| v.as_array()) {
            for hint in hints {
                let name = hint.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let kind = hint.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let conclusion = hint
                    .get("conclusion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let log_cmd = hint
                    .get("logCommand")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if log_cmd.is_empty() {
                    lines.push(format!("  hint {name} ({kind}: {conclusion})"));
                } else {
                    lines.push(format!("  hint {name} ({kind}: {conclusion}) -> {log_cmd}"));
                }
            }
        }
    } else {
        let seq = body.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        lines.push(format!("REPO {repo} seq={seq} cursor={cursor}"));
        if let Some(summary) = body.get("stateSummary").and_then(|v| v.as_object()) {
            let mut items = Vec::new();
            for key in [
                "pullRequests",
                "issues",
                "checkRuns",
                "workflowRuns",
                "commitStatuses",
                "deployments",
                "pendingDeployments",
                "releases",
            ] {
                if let Some(val) = summary.get(key).and_then(|v| v.as_u64()) {
                    items.push(format!("{key}={val}"));
                }
            }
            if !items.is_empty() {
                lines.push(format!("  {}", items.join(" ")));
            }
        }
    }
    lines.join("\n")
}

fn run_explain(args: ExplainArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo = match resolve_repo(args.repo.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            return emit_usage_error(
                args.repo.as_deref().unwrap_or(""),
                "explain",
                msg,
                args.json,
            );
        }
    };
    if args.pr == Some(0) {
        return emit_usage_error(
            &repo,
            "explain",
            "PR number must be positive".to_owned(),
            args.json,
        );
    }
    if let Some(head) = &args.head
        && (head.is_empty() || head.len() > 128)
    {
        return emit_usage_error(
            &repo,
            "explain",
            "--head must be 1..=128 characters".to_owned(),
            args.json,
        );
    }
    if args.ignore.len() > 64 {
        return emit_usage_error(
            &repo,
            "explain",
            "too many --ignore patterns (maximum is 64)".to_owned(),
            args.json,
        );
    }
    for pat in &args.ignore {
        if pat.is_empty() || pat.len() > 256 {
            return emit_usage_error(
                &repo,
                "explain",
                "--ignore patterns must be 1..=256 characters".to_owned(),
                args.json,
            );
        }
    }
    let quiet_reqs = match parse_quiet_reqs(&args.quiet) {
        Ok(list) => list,
        Err(msg) => return emit_usage_error(&repo, "explain", msg, args.json),
    };
    if quiet_reqs.len() > 1 {
        return emit_usage_error(
            &repo,
            "explain",
            "`wfg explain` supports at most one --quiet entry".to_owned(),
            args.json,
        );
    }
    if args.pr.is_none()
        && (args.head.is_some() || !args.ignore.is_empty() || !quiet_reqs.is_empty())
    {
        return emit_usage_error(
            &repo,
            "explain",
            "--head, --ignore, and --quiet require --pr <number>".to_owned(),
            args.json,
        );
    }

    let (api_key, gateway_url) = match load_runtime_credentials(paths) {
        Ok(pair) => pair,
        Err(msg) => {
            let out = VerdictOutput::simple(Verdict::Unavailable, repo, "explain", Some(msg));
            if args.json {
                if let Ok(line) = serde_json::to_string(&out) {
                    println!("{line}");
                }
            } else {
                println!("{}", out.summary_line());
            }
            return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
        }
    };

    let url = build_explain_url(
        &gateway_url,
        &repo,
        args.pr,
        args.head.as_deref(),
        &args.ignore,
        quiet_reqs.first(),
    );
    let body = match http_get_json::<serde_json::Value>(
        &url,
        Some(api_key.as_str()),
        Duration::from_secs(15),
    ) {
        Ok(val) => val,
        Err(err) => {
            let target = match args.pr {
                Some(n) => format!("pr#{n}:explain"),
                None => "explain".to_owned(),
            };
            let out =
                VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(err.to_string()));
            if args.json {
                if let Ok(line) = serde_json::to_string(&out) {
                    println!("{line}");
                }
            } else {
                println!("{}", out.summary_line());
            }
            return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
        }
    };

    if args.json {
        if let Ok(line) = serde_json::to_string(&body) {
            println!("{line}");
        }
    } else {
        println!("{}", format_explain_human(&body));
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_doctor(args: DoctorArgs, paths: &HostPaths) -> ProcessExitCode {
    let (creds_ok, creds_detail) = check_config_permissions(paths);
    let scro = detect_scro(paths);
    let skills = check_skill_drift(paths);
    let sock = default_socket_path();
    let mux_detail = if fs::symlink_metadata(&sock).is_ok() {
        let dir_ok = sock.parent().map(verify_secure_dir).transpose();
        let sock_ok = verify_socket_file(&sock, true);
        let ping_ok = ping_socket(&sock, Duration::from_millis(250));
        match (dir_ok, sock_ok, ping_ok) {
            (Ok(_), Ok(()), Ok(MuxResponse::Pong { pid, uptime_secs })) => {
                (true, format!("running (pid={pid}, uptime={uptime_secs}s)"))
            }
            (Ok(_), Ok(()), Err(_)) => (false, "stale socket file present".to_owned()),
            (Err(e), _, _) | (_, Err(e), _) => (false, e.to_string()),
            (_, _, Ok(other)) => (false, format!("unexpected ping response: {other:?}")),
        }
    } else {
        (true, "not running (direct fallback active)".to_owned())
    };

    let skills_ok = skills
        .iter()
        .all(|s| matches!(s.state, SkillState::Current));
    let overall_ok = creds_ok && mux_detail.0 && skills_ok;

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DoctorReport {
        ok: bool,
        credentials_ok: bool,
        credentials_detail: String,
        scro: config::ScroStatus,
        skills: Vec<config::SkillInstallOutcome>,
        mux_ok: bool,
        mux_detail: String,
        mux_socket: String,
    }

    let report = DoctorReport {
        ok: overall_ok,
        credentials_ok: creds_ok,
        credentials_detail: creds_detail.clone(),
        scro,
        skills,
        mux_ok: mux_detail.0,
        mux_detail: mux_detail.1.clone(),
        mux_socket: sock.display().to_string(),
    };

    if args.json {
        if let Ok(line) = serde_json::to_string(&report) {
            println!("{line}");
        }
    } else {
        println!(
            "DOCTOR {} creds={} mux={} scro={} skills={}",
            if report.ok { "OK" } else { "WARN" },
            report.credentials_detail,
            report.mux_detail,
            report.scro.detected,
            if skills_ok { "current" } else { "attention" }
        );
        if !skills_ok {
            for s in &report.skills {
                if !matches!(s.state, SkillState::Current) {
                    let state_label = match &s.state {
                        SkillState::Current => "current".to_owned(),
                        SkillState::Missing => "missing".to_owned(),
                        SkillState::Drifted => "drifted".to_owned(),
                        SkillState::Symlinked => "symlinked".to_owned(),
                        SkillState::Error(e) => format!("error: {e}"),
                    };
                    println!("  skill {} ({state_label})", s.path);
                }
            }
        }
    }

    if overall_ok {
        ProcessExitCode::from(ExitCode::Match.as_u8())
    } else {
        ProcessExitCode::from(ExitCode::Blocked.as_u8())
    }
}

fn run_mux(args: MuxArgs, paths: &HostPaths) -> ProcessExitCode {
    let sock = default_socket_path();
    match args.action {
        MuxAction::Start => {
            let (api_key, gateway_url) = match load_runtime_credentials(paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
                }
            };
            let connector = match GatewayConnector::new(
                &gateway_url,
                api_key.as_str(),
                Duration::from_secs(10),
            ) {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    eprintln!("error: {err}");
                    return ProcessExitCode::from(ExitCode::Unavailable.as_u8());
                }
            };
            let shutdown = install_shutdown_handlers();
            match MuxDaemon::start(sock, connector, MuxConfig::default(), Some(shutdown)) {
                Ok(daemon) => {
                    eprintln!(
                        "Local Multiplexer listening on {}",
                        daemon.socket_path().display()
                    );
                    let _ = daemon.wait();
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
        MuxAction::Stop => {
            match send_mux_request(&sock, &MuxRequest::Shutdown, Some(Duration::from_secs(2))) {
                Ok(MuxResponse::ShuttingDown) => {
                    println!("MUX_STOPPED {}", sock.display());
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Ok(other) => {
                    eprintln!("unexpected response: {other:?}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
                Err(err) => {
                    let msg = match err {
                        MuxError::NotFound(_) => "not running (socket not found)".to_owned(),
                        other => other.to_string(),
                    };
                    eprintln!("error: {msg}");
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
        MuxAction::Status { json } => {
            match send_mux_request(&sock, &MuxRequest::Status, Some(Duration::from_secs(2))) {
                Ok(resp) => {
                    if json {
                        if let Ok(line) = serde_json::to_string(&resp) {
                            println!("{line}");
                        }
                    } else {
                        match resp {
                            MuxResponse::Status {
                                pid,
                                uptime_secs,
                                active_waiters,
                                primary_connected,
                                rotation_count,
                                reconnect_count,
                                socket_path,
                            } => {
                                println!(
                                    "MUX_RUNNING pid={pid} uptime={uptime_secs}s waiters={active_waiters} connected={primary_connected} rotations={rotation_count} reconnects={reconnect_count} socket={socket_path}"
                                );
                            }
                            other => println!("{other:?}"),
                        }
                    }
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                Err(err) => {
                    let msg = match err {
                        MuxError::NotFound(_) => "not running (socket not found)".to_owned(),
                        other => other.to_string(),
                    };
                    if json {
                        #[derive(Serialize)]
                        struct MuxStopped<'a> {
                            running: bool,
                            error: &'a str,
                        }
                        if let Ok(line) = serde_json::to_string(&MuxStopped {
                            running: false,
                            error: &msg,
                        }) {
                            println!("{line}");
                        }
                    } else {
                        eprintln!("mux not running: {msg}");
                    }
                    ProcessExitCode::from(ExitCode::Unavailable.as_u8())
                }
            }
        }
    }
}

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "pr",
    "expr",
    "chain",
    "register",
    "unregister",
    "commands",
    "describe",
    "expand",
    "validate",
    "trust",
    "check",
    "explain",
    "run",
    "status",
    "issue",
    "release",
    "deploy",
    "event",
    "watch",
    "mux",
    "setup",
    "doctor",
    "update",
    "uninstall",
    "skill",
    "docs",
    "help",
];

fn preprocess_argv(mut argv: Vec<String>) -> Vec<String> {
    if argv.len() >= 2 {
        let first = &argv[1];
        if !first.starts_with('-')
            && !KNOWN_SUBCOMMANDS.contains(&first.as_str())
            && (first.chars().any(|c| c.is_ascii_whitespace()) || first.contains('('))
        {
            argv.insert(1, "expr".to_owned());
        }
    }
    argv
}

struct LiveWaitBackend<'a> {
    paths: &'a HostPaths,
    no_mux: bool,
    progress: bool,
}

impl WaitAndStateBackend for LiveWaitBackend<'_> {
    fn fetch_pr_state(&self, repo: &str, pr: u64) -> Result<Option<PrStateSnapshot>, String> {
        let (api_key, gateway_url) = load_runtime_credentials(self.paths)?;
        let url = build_explain_url(&gateway_url, repo, Some(pr), None, &[], None);
        let body = http_get_json::<serde_json::Value>(
            &url,
            Some(api_key.as_str()),
            Duration::from_secs(15),
        )
        .map_err(|e| e.to_string())?;
        let cursor = body
            .get("cursor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let head_sha = body
            .get("pr")
            .and_then(|p| p.get("headSha"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(Some(PrStateSnapshot { head_sha, cursor }))
    }

    fn run_wait(&self, spec: WaitSpec, since: Option<String>) -> VerdictOutput {
        let repo = spec.repo.clone();
        let target = spec.target_label();
        let (api_key, gateway_url) = match load_runtime_credentials(self.paths) {
            Ok(pair) => pair,
            Err(msg) => {
                return VerdictOutput::simple(Verdict::Unavailable, repo, target, Some(msg));
            }
        };
        if self.progress {
            eprintln!("wfg: waiting on {repo} ({target}) via {gateway_url}");
        }
        let connector =
            match GatewayConnector::new(&gateway_url, api_key.as_str(), Duration::from_secs(10)) {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    return VerdictOutput::simple(
                        Verdict::Unavailable,
                        repo,
                        target,
                        Some(err.to_string()),
                    );
                }
            };
        let sock = default_socket_path();
        let result: std::cell::RefCell<Option<VerdictOutput>> = std::cell::RefCell::new(None);
        let exit_opt = subscribe_with_fallback_streaming(
            &sock,
            SubscriptionSpec::Wait(Box::new(spec)),
            since,
            self.no_mux,
            connector,
            MuxConfig::default(),
            |resp| match resp {
                MuxResponse::Verdict(v) => {
                    *result.borrow_mut() = Some(*v);
                }
                MuxResponse::Error { code, message } => {
                    let clamped = code.min(6);
                    let mut out = VerdictOutput::simple(
                        verdict_for_error_code(clamped),
                        &repo,
                        &target,
                        Some(message),
                    );
                    out.exit_code = clamped;
                    *result.borrow_mut() = Some(out);
                }
                MuxResponse::ShuttingDown => {
                    *result.borrow_mut() = Some(VerdictOutput::simple(
                        Verdict::Unavailable,
                        &repo,
                        &target,
                        Some("local multiplexer shutting down".to_owned()),
                    ));
                }
                _ => {}
            },
        );
        result.into_inner().unwrap_or_else(|| {
            let code = exit_opt.unwrap_or(ExitCode::Unavailable);
            let mut out =
                VerdictOutput::simple(verdict_for_error_code(code.as_u8()), repo, target, None);
            out.exit_code = code.as_u8();
            out
        })
    }
}

fn resolve_repo_root(explicit: Option<&str>) -> Result<Option<std::path::PathBuf>, String> {
    if let Some(raw) = explicit {
        let p = Path::new(raw);
        let canon = fs::canonicalize(p).map_err(|e| format!("invalid --repo-root '{raw}': {e}"))?;
        if !canon.is_dir() {
            return Err(format!("--repo-root '{raw}' is not a directory"));
        }
        return Ok(Some(canon));
    }
    Ok(detect_git_root(None))
}

fn resolve_scope(explicit: Option<ScopeArg>, repo_root: Option<&Path>) -> CommandScope {
    match explicit {
        Some(s) => s.into(),
        None if repo_root.is_some() => CommandScope::Repo,
        None => CommandScope::Personal,
    }
}

fn resolve_trust_label(
    paths: &HostPaths,
    repo_root: Option<&Path>,
    repo_override: Option<&str>,
    yaml_sha256: Option<&str>,
) -> String {
    let (Some(root), Some(sha)) = (repo_root, yaml_sha256) else {
        return "untrusted_missing".to_owned();
    };
    let repo = match repo_override {
        Some(r) => validate_repo_slug(r).ok(),
        None => detect_repo_from_git_in(Some(root)).ok(),
    };
    let Some(repo) = repo else {
        return "unknown_repo".to_owned();
    };
    match check_repo_trust(paths, root, &repo, sha) {
        Ok(s) => s.as_label().to_owned(),
        Err(_) => "trust_store_error".to_owned(),
    }
}

fn run_register(args: RegisterArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "register", msg, args.json),
    };
    let scope = resolve_scope(args.scope, repo_root.as_deref());
    let written = match register_command(
        paths,
        repo_root.as_deref(),
        scope,
        &args.name,
        args.params.clone(),
        args.description.clone(),
        &args.expression,
    ) {
        Ok(p) => p,
        Err(msg) => return emit_usage_error("", "register", msg, args.json),
    };

    if args.json {
        let payload = serde_json::json!({
            "status": "ok",
            "name": args.name,
            "scope": scope.as_str(),
            "path": written.display().to_string(),
            "params": args.params,
        });
        println!("{payload}");
    } else {
        println!(
            "REGISTERED {} scope={} path={}",
            args.name,
            scope.as_str(),
            written.display()
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_unregister(args: UnregisterArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "unregister", msg, args.json),
    };
    let scope = match args.scope {
        Some(s) => s.into(),
        None => match load_registry(paths, repo_root.as_deref()) {
            Ok(reg) => match reg.commands.get(&args.name) {
                Some(cmd) => cmd.scope,
                None => {
                    return emit_usage_error(
                        "",
                        "unregister",
                        format!("command '{}' not found in any scope", args.name),
                        args.json,
                    );
                }
            },
            Err(msg) => return emit_usage_error("", "unregister", msg, args.json),
        },
    };
    let (path, removed) = match unregister_command(paths, repo_root.as_deref(), scope, &args.name) {
        Ok(res) => res,
        Err(msg) => return emit_usage_error("", "unregister", msg, args.json),
    };
    if !removed {
        return emit_usage_error(
            "",
            "unregister",
            format!(
                "command '{}' not found in {} scope",
                args.name,
                scope.as_str()
            ),
            args.json,
        );
    }
    if args.json {
        let payload = serde_json::json!({
            "status": "ok",
            "name": args.name,
            "scope": scope.as_str(),
            "path": path.display().to_string(),
            "removed": true,
        });
        println!("{payload}");
    } else {
        println!(
            "UNREGISTERED {} scope={} path={}",
            args.name,
            scope.as_str(),
            path.display()
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_commands(args: CommandsArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "commands", msg, args.json),
    };
    let registry = match load_registry(paths, repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "commands", msg, args.json),
    };
    let repo_trust = if registry.repo_yaml_sha256.is_some() {
        resolve_trust_label(
            paths,
            registry.repo_root.as_deref(),
            args.repo.as_deref(),
            registry.repo_yaml_sha256.as_deref(),
        )
    } else {
        "none".to_owned()
    };

    if args.json {
        let items: Vec<serde_json::Value> = registry
            .commands
            .values()
            .map(|c| {
                serde_json::json!({
                    "name": c.name,
                    "scope": c.scope.as_str(),
                    "sourcePath": c.source_path.display().to_string(),
                    "params": c.params,
                    "description": c.description,
                    "run": c.run,
                    "trustState": if c.scope == CommandScope::Repo {
                        repo_trust.as_str()
                    } else {
                        "not_required"
                    },
                })
            })
            .collect();
        let payload = serde_json::json!({
            "commands": items,
            "repoTrust": repo_trust,
            "repoYamlSha256": registry.repo_yaml_sha256,
        });
        println!("{payload}");
    } else if registry.commands.is_empty() {
        println!("No custom commands registered.");
    } else {
        for c in registry.commands.values() {
            let params = if c.params.is_empty() {
                String::new()
            } else {
                format!(" <{}>", c.params.join("> <"))
            };
            let desc = c
                .description
                .as_deref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default();
            let trust = if c.scope == CommandScope::Repo {
                format!(" trust={repo_trust}")
            } else {
                String::new()
            };
            println!("{}{params} [{}]{trust}{desc}", c.name, c.scope.as_str());
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_describe(args: DescribeArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "describe", msg, args.json),
    };
    let registry = match load_registry(paths, repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "describe", msg, args.json),
    };
    let Some(cmd) = registry.commands.get(&args.name) else {
        return emit_usage_error(
            "",
            "describe",
            format!("unknown command '{}'", args.name),
            args.json,
        );
    };
    let trust_state = if cmd.scope == CommandScope::Repo {
        resolve_trust_label(
            paths,
            registry.repo_root.as_deref(),
            args.repo.as_deref(),
            registry.repo_yaml_sha256.as_deref(),
        )
    } else {
        "not_required".to_owned()
    };

    if args.json {
        let payload = serde_json::json!({
            "name": cmd.name,
            "scope": cmd.scope.as_str(),
            "sourcePath": cmd.source_path.display().to_string(),
            "params": cmd.params,
            "description": cmd.description,
            "run": cmd.run,
            "trustState": trust_state,
            "repoYamlSha256": if cmd.scope == CommandScope::Repo {
                registry.repo_yaml_sha256
            } else {
                None
            },
        });
        println!("{payload}");
    } else {
        println!("{} [{}] trust={trust_state}", cmd.name, cmd.scope.as_str());
        println!("  source: {}", cmd.source_path.display());
        if !cmd.params.is_empty() {
            println!("  params: {}", cmd.params.join(", "));
        }
        if let Some(d) = &cmd.description {
            println!("  description: {d}");
        }
        println!("  run: {}", cmd.run);
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_expand(args: ExpandArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "expand", msg, args.json),
    };
    let registry = match load_registry(paths, repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error("", "expand", msg, args.json),
    };
    let plan = match expand_command(&registry, &args.name, &args.args, args.pr) {
        Ok(p) => p,
        Err(msg) => return emit_usage_error("", "expand", msg, args.json),
    };
    let trust_state = if plan.uses_repo_scope {
        resolve_trust_label(
            paths,
            registry.repo_root.as_deref(),
            args.repo.as_deref(),
            registry.repo_yaml_sha256.as_deref(),
        )
    } else {
        "not_required".to_owned()
    };
    let perms = plan.required_permissions();

    if args.json {
        let payload = serde_json::json!({
            "command": args.name,
            "planDigest": plan.plan_digest,
            "hasMutations": plan.has_mutations,
            "usesRepoScope": plan.uses_repo_scope,
            "trustState": trust_state,
            "requiredPermissions": perms,
            "referencedCommands": plan.referenced_commands,
            "referencedPrs": plan.referenced_prs,
            "stages": plan.stages,
        });
        println!("{payload}");
    } else {
        println!(
            "EXPAND {} stages={} mutations={} repoScope={} trust={} digest={}",
            args.name,
            plan.stages.len(),
            plan.has_mutations,
            plan.uses_repo_scope,
            trust_state,
            &plan.plan_digest[..12.min(plan.plan_digest.len())]
        );
        if !perms.is_empty() {
            println!("  permissions: {}", perms.join(", "));
        }
        for stage in &plan.stages {
            match stage {
                commands_registry::PlanStage::Wait {
                    stage_index,
                    canonical,
                    ..
                } => println!("  [{stage_index}] wait: {canonical}"),
                commands_registry::PlanStage::Action {
                    stage_index,
                    pr_number,
                    action,
                } => {
                    let arg = action
                        .arg_str()
                        .map(|a| format!(" {a}"))
                        .unwrap_or_default();
                    let pr_label = pr_number.map_or_else(String::new, |n| format!(" pr#{n}"));
                    println!(
                        "  [{stage_index}] action{pr_label}: {}{arg}",
                        action.kind_str()
                    );
                }
            }
        }
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn run_validate(args: ValidateArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            if args.json {
                let payload = serde_json::json!({
                    "ok": false,
                    "checked": 0,
                    "errors": [{ "name": "", "scope": "", "error": msg }],
                });
                println!("{payload}");
                return ProcessExitCode::from(ExitCode::UsageError.as_u8());
            }
            return emit_usage_error("", "validate", msg, false);
        }
    };
    let registry = match load_registry(paths, repo_root.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            if args.json {
                let payload = serde_json::json!({
                    "ok": false,
                    "checked": 0,
                    "errors": [{ "name": "", "scope": "", "error": msg }],
                });
                println!("{payload}");
                return ProcessExitCode::from(ExitCode::UsageError.as_u8());
            }
            return emit_usage_error("", "validate", msg, false);
        }
    };
    let errors = validate_registry(&registry);
    let ok = errors.is_empty();
    if args.json {
        let err_json: Vec<serde_json::Value> = errors
            .iter()
            .map(|(name, scope, msg)| {
                serde_json::json!({
                    "name": name,
                    "scope": scope.as_str(),
                    "error": msg,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "ok": ok,
            "checked": registry.all_entries.len(),
            "errors": err_json,
        });
        println!("{payload}");
    } else if ok {
        println!("VALIDATE_OK checked={}", registry.all_entries.len());
    } else {
        for (name, scope, msg) in &errors {
            eprintln!("error: {name} [{}]: {msg}", scope.as_str());
        }
    }
    if ok {
        ProcessExitCode::from(ExitCode::Match.as_u8())
    } else {
        ProcessExitCode::from(ExitCode::UsageError.as_u8())
    }
}

fn run_trust(args: TrustArgs, paths: &HostPaths) -> ProcessExitCode {
    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return emit_usage_error(
                "",
                "trust",
                "not inside a git repository; pass --repo-root <dir>".to_owned(),
                args.json,
            );
        }
        Err(msg) => return emit_usage_error("", "trust", msg, args.json),
    };
    let repo = match args.repo.as_deref() {
        Some(raw) => match validate_repo_slug(raw) {
            Ok(r) => r,
            Err(e) => return emit_usage_error("", "trust", e.to_string(), args.json),
        },
        None => match detect_repo_from_git_in(Some(&repo_root)) {
            Ok(r) => r,
            Err(msg) => return emit_usage_error("", "trust", msg, args.json),
        },
    };

    if args.revoke {
        let removed = match revoke_repo_trust(paths, &repo_root, &repo) {
            Ok(v) => v,
            Err(msg) => return emit_usage_error(&repo, "trust", msg, args.json),
        };
        if args.json {
            let payload = serde_json::json!({
                "status": "revoked",
                "repo": repo,
                "repoRoot": repo_root.display().to_string(),
                "removed": removed,
            });
            println!("{payload}");
        } else {
            println!("TRUST_REVOKED {repo} removed={removed}");
        }
        return ProcessExitCode::from(ExitCode::Match.as_u8());
    }

    // Parse and validate .wfg.yaml once, reusing the exact SHA-256 of the parsed bytes.
    let registry = match load_registry(paths, Some(&repo_root)) {
        Ok(r) => r,
        Err(msg) => return emit_usage_error(&repo, "trust", msg, args.json),
    };
    let Some(sha) = registry.repo_yaml_sha256.clone() else {
        return emit_usage_error(
            &repo,
            "trust",
            format!(
                "no .wfg.yaml found at {}",
                repo_root.join(".wfg.yaml").display()
            ),
            args.json,
        );
    };
    let repo_errors: Vec<String> = validate_registry(&registry)
        .into_iter()
        .filter(|(_, scope, _)| *scope == CommandScope::Repo)
        .map(|(name, _, msg)| format!("{name}: {msg}"))
        .collect();
    if !repo_errors.is_empty() {
        return emit_usage_error(
            &repo,
            "trust",
            format!(
                "refusing to trust invalid .wfg.yaml: {}",
                repo_errors.join("; ")
            ),
            args.json,
        );
    }
    let mut mutating_commands = Vec::new();
    for cmd in registry
        .all_entries
        .iter()
        .filter(|c| c.scope == CommandScope::Repo)
    {
        let mut temp_reg = registry.clone();
        temp_reg.commands.insert(cmd.name.clone(), cmd.clone());
        let dummy = commands_registry::infer_dummy_args(&cmd.params, &cmd.run);
        if let Ok(plan) = expand_command(&temp_reg, &cmd.name, &dummy, Some(1))
            && plan.has_mutations
            && !mutating_commands.contains(&cmd.name)
        {
            mutating_commands.push(cmd.name.clone());
        }
    }

    let entry = match trust_repo(paths, &repo_root, &repo, &sha) {
        Ok(e) => e,
        Err(msg) => return emit_usage_error(&repo, "trust", msg, args.json),
    };
    if args.json {
        let payload = serde_json::json!({
            "repoRoot": entry.repo_root,
            "repo": entry.repo,
            "wfgYamlSha256": entry.wfg_yaml_sha256,
            "trustedAt": entry.trusted_at,
            "mutatingCommands": mutating_commands,
        });
        println!("{payload}");
    } else {
        let mut_suffix = if mutating_commands.is_empty() {
            String::new()
        } else {
            format!(" mutating={}", mutating_commands.join(","))
        };
        println!(
            "TRUSTED {} sha256={}{mut_suffix}",
            entry.repo,
            &entry.wfg_yaml_sha256[..12.min(entry.wfg_yaml_sha256.len())]
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

struct RunPlanParams<'a> {
    repo: &'a str,
    target_label: &'a str,
    head: Option<String>,
    follow_head: bool,
    since: Option<String>,
    timeout_raw: &'a str,
    dry_run: bool,
    no_mux: bool,
    progress: bool,
    json: bool,
    detach: DetachOptions,
}

fn run_or_detach_wait(
    paths: &HostPaths,
    spec: WaitSpec,
    since: Option<String>,
    common: &CommonWaitFlags,
    until_action: bool,
) -> ProcessExitCode {
    let opts = common.detach_options(until_action);
    if let Err(msg) = opts.validate() {
        return emit_simple_error(ExitCode::UsageError, "invalid_flags", &msg, common.json);
    }
    if opts.detach {
        let (api_key, gateway_url) = match load_runtime_credentials(paths) {
            Ok(pair) => pair,
            Err(msg) => {
                return emit_simple_error(
                    ExitCode::Unavailable,
                    "credentials_missing",
                    &msg,
                    common.json,
                );
            }
        };
        return register_detached_wait_http(
            &gateway_url,
            api_key.as_str(),
            &spec,
            &opts,
            None,
            common.json,
        );
    }
    execute_subscription(
        paths,
        SubscriptionSpec::Wait(Box::new(spec)),
        since,
        common.no_mux,
        common.progress,
        common.json,
        None,
    )
}

fn run_expanded_plan(
    paths: &HostPaths,
    registry: &CommandRegistry,
    plan: &ExpandedPlan,
    params: RunPlanParams<'_>,
) -> ProcessExitCode {
    let RunPlanParams {
        repo,
        target_label,
        head,
        follow_head,
        since,
        timeout_raw,
        dry_run,
        no_mux,
        progress,
        json,
        detach,
    } = params;
    if let Err(msg) = detach.validate() {
        return emit_usage_error(repo, target_label, msg, json);
    }
    let timeout_secs = match parse_timeout_secs(timeout_raw) {
        Ok(s) => s,
        Err(e) => return emit_usage_error(repo, target_label, e.to_string(), json),
    };
    if let Err(msg) = validate_optional_cursor(&since) {
        return emit_usage_error(repo, target_label, msg, json);
    }
    let opts = ExecutionOptions {
        repo: repo.to_owned(),
        repo_root: registry.repo_root.as_deref(),
        repo_yaml_sha256: registry.repo_yaml_sha256.as_deref(),
        head,
        follow_head,
        initial_since: since,
        timeout_secs,
        dry_run,
    };

    if dry_run {
        let preview = build_dry_run_preview(paths, plan, &opts, target_label);
        if json {
            if let Ok(line) = serde_json::to_string(&preview) {
                println!("{line}");
            }
        } else {
            println!("{}", preview.summary_line());
            for stage in &preview.stages {
                match stage {
                    commands_registry::PlanStage::Wait {
                        stage_index,
                        canonical,
                        ..
                    } => println!("  [{stage_index}] wait: {canonical}"),
                    commands_registry::PlanStage::Action {
                        stage_index,
                        pr_number,
                        action,
                    } => {
                        let arg = action
                            .arg_str()
                            .map(|a| format!(" {a}"))
                            .unwrap_or_default();
                        let pr_label = pr_number.map_or_else(String::new, |n| format!(" pr#{n}"));
                        println!(
                            "  [{stage_index}] action{pr_label}: {}{arg}",
                            action.kind_str()
                        );
                    }
                }
            }
        }
        return ProcessExitCode::from(ExitCode::Match.as_u8());
    }

    // Reject ambiguous --head on multi-PR plans before taking the wait fast path.
    if opts.head.is_some() && plan.referenced_prs.len() > 1 {
        return emit_usage_error(
            repo,
            target_label,
            "--head is ambiguous on multi-PR plans; pin a single PR or omit --head for automatic per-PR pinning"
                .to_owned(),
            json,
        );
    }

    // Pure-wait plans (even multi-stage `then`) collapse into one server-side subscription.
    if !plan.has_mutations
        && let Some(expr) = plan.as_single_wait_expr()
    {
        let since_seq = match &opts.initial_since {
            Some(raw) => match parse_cursor(raw) {
                Ok(n) => Some(n),
                Err(e) => return emit_usage_error(repo, target_label, e.to_string(), json),
            },
            None => None,
        };
        let composite = wfg_proto::expr::CompositeTarget {
            version: 1,
            expr,
            head_sha: opts.head.clone(),
            follow_head: if opts.follow_head { Some(true) } else { None },
            default_pr_number: if plan.referenced_prs.len() == 1 {
                Some(plan.referenced_prs[0])
            } else {
                None
            },
            since_seq,
            label: Some(target_label.to_owned()),
        };
        if let Err(err) = wfg_proto::expr::validate_composite_target(&composite) {
            return emit_usage_error(repo, target_label, err.to_string(), json);
        }
        let spec = WaitSpec {
            target: WaitTarget::Composite,
            repo: repo.to_owned(),
            pr_numbers: plan.referenced_prs.clone(),
            head: opts.head.clone(),
            follow_head: opts.follow_head,
            timeout_secs,
            since: opts.initial_since.clone(),
            composite: Some(Box::new(composite)),
            ..WaitSpec::default()
        };
        if detach.detach {
            let (api_key, gateway_url) = match load_runtime_credentials(paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    return emit_simple_error(
                        ExitCode::Unavailable,
                        "credentials_missing",
                        &msg,
                        json,
                    );
                }
            };
            return register_detached_wait_http(
                &gateway_url,
                api_key.as_str(),
                &spec,
                &detach,
                None,
                json,
            );
        }
        return execute_subscription(
            paths,
            SubscriptionSpec::Wait(Box::new(spec)),
            opts.initial_since,
            no_mux,
            progress,
            json,
            None,
        );
    }

    if detach.detach {
        if !detach.until_action {
            return emit_usage_error(
                repo,
                target_label,
                "wfg_ Machine Keys are subscribe-only so local mutations cannot run server-side; pass --until-action to register the pre-mutation wait stage and run the action on `wfg inbox claim`"
                    .to_owned(),
                json,
            );
        }
        let Some((pr_numbers, expr)) = plan.leading_wait_prefix() else {
            return emit_usage_error(
                repo,
                target_label,
                "cannot detach with --until-action: plan starts directly with a local mutation stage"
                    .to_owned(),
                json,
            );
        };
        let next_action = plan.stages.iter().find_map(|stage| match stage {
            commands_registry::PlanStage::Action {
                stage_index,
                pr_number,
                action,
            } => Some(serde_json::json!({
                "stageIndex": stage_index,
                "prNumber": pr_number,
                "kind": action.kind_str(),
                "arg": action.arg_str(),
            })),
            commands_registry::PlanStage::Wait { .. } => None,
        });
        let since_seq = match &opts.initial_since {
            Some(raw) => match parse_cursor(raw) {
                Ok(n) => Some(n),
                Err(e) => return emit_usage_error(repo, target_label, e.to_string(), json),
            },
            None => None,
        };
        let composite = wfg_proto::expr::CompositeTarget {
            version: 1,
            expr: expr.clone(),
            head_sha: opts.head.clone(),
            follow_head: if opts.follow_head { Some(true) } else { None },
            default_pr_number: if pr_numbers.len() == 1 {
                Some(pr_numbers[0])
            } else {
                None
            },
            since_seq,
            label: Some(target_label.to_owned()),
        };
        if let Err(err) = wfg_proto::expr::validate_composite_target(&composite) {
            return emit_usage_error(repo, target_label, err.to_string(), json);
        }
        let spec = WaitSpec {
            target: WaitTarget::Composite,
            repo: repo.to_owned(),
            pr_numbers: pr_numbers.clone(),
            head: opts.head.clone(),
            follow_head: opts.follow_head,
            timeout_secs,
            since: opts.initial_since.clone(),
            composite: Some(Box::new(composite)),
            ..WaitSpec::default()
        };
        let (api_key, gateway_url) = match load_runtime_credentials(paths) {
            Ok(pair) => pair,
            Err(msg) => {
                return emit_simple_error(ExitCode::Unavailable, "credentials_missing", &msg, json);
            }
        };
        return register_detached_wait_http(
            &gateway_url,
            api_key.as_str(),
            &spec,
            &detach,
            next_action,
            json,
        );
    }

    let backend = LiveWaitBackend {
        paths,
        no_mux,
        progress,
    };
    let gh = GhCommandRunner::default();
    let out = execute_plan(paths, plan, &opts, target_label, &backend, &gh);
    ProcessExitCode::from(emit_verdict(&out, json))
}

fn run_check(args: CheckArgs) -> ProcessExitCode {
    if args.pr == Some(0) {
        if args.json {
            let payload = serde_json::json!({
                "ok": false,
                "error": "PR number must be positive",
            });
            println!("{payload}");
        } else {
            eprintln!("error: PR number must be positive");
        }
        return ProcessExitCode::from(ExitCode::UsageError.as_u8());
    }
    let expr = match wfg_proto::expr::parse_expr(&args.expression, args.pr) {
        Ok(e) => e,
        Err(err) => {
            if args.json {
                let payload = serde_json::json!({
                    "ok": false,
                    "error": err.to_string(),
                });
                println!("{payload}");
            } else {
                eprintln!("error: {err}");
            }
            return ProcessExitCode::from(ExitCode::UsageError.as_u8());
        }
    };
    let analysis = wfg_proto::expr::analyze_expr(&expr);
    if args.json {
        let payload = serde_json::json!({
            "ok": true,
            "canonical": analysis.canonical,
            "referencedPrs": analysis.referenced_prs,
            "leafIds": analysis.leaf_ids,
            "timers": analysis.timers,
            "depth": analysis.depth,
            "leafCount": analysis.leaf_count,
            "distinctTargets": analysis.distinct_targets,
            "estimatedSnapshotReads": analysis.estimated_snapshot_reads,
            "expr": expr,
        });
        println!("{payload}");
    } else {
        println!(
            "OK {} prs={:?} leaves={} depth={} timers={} reads={}",
            analysis.canonical,
            analysis.referenced_prs,
            analysis.leaf_count,
            analysis.depth,
            analysis.timers.len(),
            analysis.estimated_snapshot_reads
        );
    }
    ProcessExitCode::from(ExitCode::Match.as_u8())
}

fn main() -> ProcessExitCode {
    let argv = preprocess_argv(std::env::args().collect());
    let cli = Cli::parse_from(argv);
    let paths = HostPaths::from_env();

    match cli.command {
        Command::Skill(args) => {
            if args.install {
                let skills = install_skill_files(&paths);
                let has_warning = skills
                    .iter()
                    .any(|s| matches!(s.state, SkillState::Symlinked | SkillState::Error(_)));
                if args.json {
                    #[derive(Serialize)]
                    #[serde(rename_all = "camelCase")]
                    struct SkillInstallSummary {
                        status: &'static str,
                        skills: Vec<config::SkillInstallOutcome>,
                    }
                    let summary = SkillInstallSummary {
                        status: if has_warning {
                            "ok_with_warnings"
                        } else {
                            "ok"
                        },
                        skills,
                    };
                    if let Ok(line) = serde_json::to_string(&summary) {
                        println!("{line}");
                    }
                } else {
                    if has_warning {
                        eprintln!(
                            "warning: one or more SKILL.md targets were skipped (symlink or error)."
                        );
                    }
                    let installed = skills
                        .iter()
                        .filter(|s| matches!(s.state, SkillState::Current))
                        .count();
                    println!(
                        "SKILL_INSTALL_OK installed={installed} total={}",
                        skills.len()
                    );
                }
                ProcessExitCode::from(ExitCode::Match.as_u8())
            } else {
                print!("{}", docs::EMBEDDED_SKILL_MD);
                ProcessExitCode::from(ExitCode::Match.as_u8())
            }
        }
        Command::Docs { topic } => match topic {
            None => {
                print!("{}", format_topic_index());
                ProcessExitCode::from(ExitCode::Match.as_u8())
            }
            Some(slug) => match find_topic(&slug) {
                Some(entry) => {
                    println!("{}", entry.content.trim_end());
                    ProcessExitCode::from(ExitCode::Match.as_u8())
                }
                None => {
                    eprintln!("unknown docs topic '{slug}'.\n{}", format_topic_index());
                    ProcessExitCode::from(ExitCode::UsageError.as_u8())
                }
            },
        },
        Command::Update => {
            println!(
                "wfg {} — upgrade with `uv tool upgrade wfg`, `pip install -U wfg`, or `npm install -g wait-for-git`",
                env!("CARGO_PKG_VERSION")
            );
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Uninstall(args) => {
            let sock = default_socket_path();
            if fs::symlink_metadata(&sock).is_ok() {
                let _ =
                    send_mux_request(&sock, &MuxRequest::Shutdown, Some(Duration::from_secs(2)));
            }
            let (removed, skipped) = uninstall_files(&paths, args.purge);
            for s in &skipped {
                eprintln!("skipped: {s}");
            }
            println!(
                "UNINSTALL_OK removed={} skipped={} purged={}",
                removed.len(),
                skipped.len(),
                args.purge
            );
            ProcessExitCode::from(ExitCode::Match.as_u8())
        }
        Command::Setup(args) => run_setup(args, &paths),
        Command::Doctor(args) => run_doctor(args, &paths),
        Command::Mux(args) => run_mux(args, &paths),
        Command::Register(args) => run_register(args, &paths),
        Command::Unregister(args) => run_unregister(args, &paths),
        Command::Commands(args) => run_commands(args, &paths),
        Command::Describe(args) => run_describe(args, &paths),
        Command::Expand(args) => run_expand(args, &paths),
        Command::Validate(args) => run_validate(args, &paths),
        Command::Trust(args) => run_trust(args, &paths),
        Command::Chain(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "chain",
                        msg,
                        args.common.json,
                    );
                }
            };
            let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
                Ok(r) => r,
                Err(msg) => return emit_usage_error(&repo, "chain", msg, args.common.json),
            };
            let registry = match load_registry(&paths, repo_root.as_deref()) {
                Ok(r) => r,
                Err(msg) => return emit_usage_error(&repo, "chain", msg, args.common.json),
            };
            let plan = match expand_expression(&registry, &args.expression, args.pr) {
                Ok(p) => p,
                Err(msg) => return emit_usage_error(&repo, "chain", msg, args.common.json),
            };
            let target_label = args
                .pr
                .map_or_else(|| "chain".to_owned(), |n| format!("pr#{n}:chain"));
            run_expanded_plan(
                &paths,
                &registry,
                &plan,
                RunPlanParams {
                    repo: &repo,
                    target_label: &target_label,
                    head: args.head,
                    follow_head: args.follow_head,
                    since: args.since,
                    timeout_raw: &args.common.timeout,
                    dry_run: args.dry_run,
                    no_mux: args.common.no_mux,
                    progress: args.common.progress,
                    json: args.common.json,
                    detach: args.common.detach_options(args.until_action),
                },
            )
        }
        Command::Check(args) => run_check(args),
        Command::Expr(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "expr",
                        msg,
                        args.common.json,
                    );
                }
            };
            let spec = match build_composite_spec(
                &args.expression,
                args.pr,
                args.head,
                args.follow_head,
                args.since.clone(),
                &args.common.timeout,
                repo.clone(),
            ) {
                Ok(s) => s,
                Err(msg) => return emit_usage_error(&repo, "expr", msg, args.common.json),
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, false)
        }
        Command::Explain(args) => run_explain(args, &paths),
        Command::Pr(args) => {
            if is_pr_explain_invocation(&args) {
                if args.common.detach
                    || args.until_action
                    || args.common.destination.is_some()
                    || args.common.intent_id.is_some()
                    || args.common.label.is_some()
                {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "pr:explain",
                        "--detach flags are not supported on `wfg pr explain`".to_owned(),
                        args.common.json,
                    );
                }
                let explain_args = match build_explain_args_from_pr(&args) {
                    Ok(a) => a,
                    Err(msg) => {
                        return emit_usage_error(
                            args.common.repo.as_deref().unwrap_or(""),
                            "pr:explain",
                            msg,
                            args.common.json,
                        );
                    }
                };
                return run_explain(explain_args, &paths);
            }
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "pr",
                        msg,
                        args.common.json,
                    );
                }
            };
            // Dispatch `wfg pr <n> chain '<expr>'` and `wfg pr <n> <custom-cmd> [ARGS...]`
            // through the 3-scope YAML command registry and frozen plan executor.
            if let Some((first, rest)) = args.positionals.split_first()
                && let Ok(num) = first.parse::<u64>()
                && num > 0
                && !rest.is_empty()
            {
                let second = &rest[0];
                let cmd_args = &rest[1..];
                let is_chain = second.eq_ignore_ascii_case("chain") && cmd_args.len() == 1;
                let is_builtin_mode = cmd_args.is_empty() && parse_pr_mode(second).is_ok();
                if is_chain {
                    if let Err(msg) = reject_incompatible_pr_expr_flags(&args) {
                        return emit_usage_error(&repo, "pr", msg, args.common.json);
                    }
                    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
                    };
                    let registry = match load_registry(&paths, repo_root.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
                    };
                    let plan = match expand_expression(&registry, &cmd_args[0], Some(num)) {
                        Ok(p) => p,
                        Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
                    };
                    return run_expanded_plan(
                        &paths,
                        &registry,
                        &plan,
                        RunPlanParams {
                            repo: &repo,
                            target_label: &format!("pr#{num}:chain"),
                            head: args.head,
                            follow_head: args.follow_head,
                            since: args.since,
                            timeout_raw: &args.common.timeout,
                            dry_run: args.dry_run,
                            no_mux: args.common.no_mux,
                            progress: args.common.progress,
                            json: args.common.json,
                            detach: args.common.detach_options(args.until_action),
                        },
                    );
                }
                if !is_builtin_mode {
                    let repo_root = match resolve_repo_root(args.repo_root.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
                    };
                    let registry = match load_registry(&paths, repo_root.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
                    };
                    if registry.commands.contains_key(second) {
                        if let Err(msg) = reject_incompatible_pr_expr_flags(&args) {
                            return emit_usage_error(&repo, "pr", msg, args.common.json);
                        }
                        let plan = match expand_command(&registry, second, cmd_args, Some(num)) {
                            Ok(p) => p,
                            Err(msg) => {
                                return emit_usage_error(&repo, "pr", msg, args.common.json);
                            }
                        };
                        return run_expanded_plan(
                            &paths,
                            &registry,
                            &plan,
                            RunPlanParams {
                                repo: &repo,
                                target_label: &format!("pr#{num}:{second}"),
                                head: args.head,
                                follow_head: args.follow_head,
                                since: args.since,
                                timeout_raw: &args.common.timeout,
                                dry_run: args.dry_run,
                                no_mux: args.common.no_mux,
                                progress: args.common.progress,
                                json: args.common.json,
                                detach: args.common.detach_options(args.until_action),
                            },
                        );
                    }
                    if cmd_args.is_empty() && should_parse_pr_second_as_expr(second) {
                        if let Err(msg) = reject_incompatible_pr_expr_flags(&args) {
                            return emit_usage_error(&repo, "pr", msg, args.common.json);
                        }
                        let plan = match expand_expression(&registry, second, Some(num)) {
                            Ok(p) => p,
                            Err(msg) => {
                                return emit_usage_error(&repo, "pr", msg, args.common.json);
                            }
                        };
                        return run_expanded_plan(
                            &paths,
                            &registry,
                            &plan,
                            RunPlanParams {
                                repo: &repo,
                                target_label: &format!("pr#{num}:expr"),
                                head: args.head,
                                follow_head: args.follow_head,
                                since: args.since,
                                timeout_raw: &args.common.timeout,
                                dry_run: args.dry_run,
                                no_mux: args.common.no_mux,
                                progress: args.common.progress,
                                json: args.common.json,
                                detach: args.common.detach_options(args.until_action),
                            },
                        );
                    }
                }
            }
            if args.dry_run {
                return emit_usage_error(
                    &repo,
                    "pr",
                    "--dry-run is only supported with custom commands, expressions, or chains"
                        .to_owned(),
                    args.common.json,
                );
            }
            let spec = match build_pr_spec(&args, repo.clone()) {
                Ok(s) => s,
                Err(msg) => return emit_usage_error(&repo, "pr", msg, args.common.json),
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, args.until_action)
        }
        Command::Run(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "run",
                        msg,
                        args.common.json,
                    );
                }
            };
            let spec = match build_run_spec(&args, repo.clone()) {
                Ok(s) => s,
                Err(msg) => return emit_usage_error(&repo, "run", msg, args.common.json),
            };
            run_or_detach_wait(&paths, spec, None, &args.common, false)
        }
        Command::Status(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "status",
                        msg,
                        args.common.json,
                    );
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    return emit_usage_error(&repo, "status", e.to_string(), args.common.json);
                }
            };
            let spec = WaitSpec {
                target: WaitTarget::Status,
                repo,
                sha: Some(args.sha),
                context: Some(args.context),
                timeout_secs,
                ..WaitSpec::default()
            };
            run_or_detach_wait(&paths, spec, None, &args.common, false)
        }
        Command::Issue(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "issue",
                        msg,
                        args.common.json,
                    );
                }
            };
            let spec = match build_issue_spec(&args, repo.clone()) {
                Ok(s) => s,
                Err(msg) => return emit_usage_error(&repo, "issue", msg, args.common.json),
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, false)
        }
        Command::Release(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "release",
                        msg,
                        args.common.json,
                    );
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    return emit_usage_error(&repo, "release", e.to_string(), args.common.json);
                }
            };
            if let Err(msg) = validate_optional_cursor(&args.since) {
                return emit_usage_error(&repo, "release", msg, args.common.json);
            }
            let spec = WaitSpec {
                target: WaitTarget::Release,
                repo,
                tag: args.tag,
                since: args.since.clone(),
                timeout_secs,
                ..WaitSpec::default()
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, false)
        }
        Command::Deploy(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "deploy",
                        msg,
                        args.common.json,
                    );
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    return emit_usage_error(&repo, "deploy", e.to_string(), args.common.json);
                }
            };
            if let Err(msg) = validate_optional_cursor(&args.since) {
                return emit_usage_error(&repo, "deploy", msg, args.common.json);
            }
            let spec = WaitSpec {
                target: WaitTarget::Deploy,
                repo,
                environment: args.environment,
                sha: args.sha,
                since: args.since.clone(),
                timeout_secs,
                ..WaitSpec::default()
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, false)
        }
        Command::Event(args) => {
            let repo = match resolve_repo(args.common.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.common.repo.as_deref().unwrap_or(""),
                        "event",
                        msg,
                        args.common.json,
                    );
                }
            };
            let timeout_secs = match parse_timeout_secs(&args.common.timeout) {
                Ok(s) => s,
                Err(e) => {
                    return emit_usage_error(&repo, "event", e.to_string(), args.common.json);
                }
            };
            if let Err(msg) = validate_optional_cursor(&args.since) {
                return emit_usage_error(&repo, "event", msg, args.common.json);
            }
            let spec = WaitSpec {
                target: WaitTarget::Event,
                repo,
                event_key: Some(args.on),
                since: args.since.clone(),
                timeout_secs,
                ..WaitSpec::default()
            };
            run_or_detach_wait(&paths, spec, args.since, &args.common, false)
        }
        Command::Waits(args) => {
            let (api_key, gateway_url) = match load_runtime_credentials(&paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    let is_json = matches!(
                        args.action,
                        WaitsCommand::List { json: true, .. }
                            | WaitsCommand::Cancel { json: true, .. }
                    );
                    return emit_simple_error(
                        ExitCode::Unavailable,
                        "credentials_missing",
                        &msg,
                        is_json,
                    );
                }
            };
            match args.action {
                WaitsCommand::List { repo, status, json } => {
                    let resolved_repo = match resolve_repo(repo.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return emit_usage_error(
                                repo.as_deref().unwrap_or(""),
                                "waits:list",
                                msg,
                                json,
                            );
                        }
                    };
                    run_waits_list(&gateway_url, api_key.as_str(), &resolved_repo, status, json)
                }
                WaitsCommand::Cancel {
                    wait_id,
                    repo,
                    json,
                } => {
                    let resolved_repo = match resolve_repo(repo.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return emit_usage_error(
                                repo.as_deref().unwrap_or(""),
                                "waits:cancel",
                                msg,
                                json,
                            );
                        }
                    };
                    run_waits_cancel(
                        &gateway_url,
                        api_key.as_str(),
                        &resolved_repo,
                        &wait_id,
                        json,
                    )
                }
            }
        }
        Command::Inbox(args) => {
            let (api_key, gateway_url) = match load_runtime_credentials(&paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    let is_json = matches!(
                        args.action,
                        InboxCommand::List { json: true, .. }
                            | InboxCommand::Claim { json: true, .. }
                            | InboxCommand::Ack { json: true, .. }
                    );
                    return emit_simple_error(
                        ExitCode::Unavailable,
                        "credentials_missing",
                        &msg,
                        is_json,
                    );
                }
            };
            match args.action {
                InboxCommand::List {
                    repo,
                    include_acked,
                    json,
                } => {
                    let resolved_repo = match resolve_repo(repo.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return emit_usage_error(
                                repo.as_deref().unwrap_or(""),
                                "inbox:list",
                                msg,
                                json,
                            );
                        }
                    };
                    run_inbox_list(
                        &gateway_url,
                        api_key.as_str(),
                        &resolved_repo,
                        include_acked,
                        json,
                    )
                }
                InboxCommand::Claim {
                    repo,
                    consumer,
                    lease,
                    max_items,
                    wait_id,
                    ack,
                    json,
                } => {
                    let resolved_repo = match resolve_repo(repo.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return emit_usage_error(
                                repo.as_deref().unwrap_or(""),
                                "inbox:claim",
                                msg,
                                json,
                            );
                        }
                    };
                    run_inbox_claim(
                        &gateway_url,
                        api_key.as_str(),
                        &resolved_repo,
                        consumer.as_deref(),
                        &lease,
                        max_items,
                        wait_id,
                        ack,
                        json,
                    )
                }
                InboxCommand::Ack {
                    inbox_id,
                    repo,
                    generation,
                    json,
                } => {
                    let resolved_repo = match resolve_repo(repo.as_deref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return emit_usage_error(
                                repo.as_deref().unwrap_or(""),
                                "inbox:ack",
                                msg,
                                json,
                            );
                        }
                    };
                    run_inbox_ack(
                        &gateway_url,
                        api_key.as_str(),
                        &resolved_repo,
                        &inbox_id,
                        generation,
                        json,
                    )
                }
            }
        }
        Command::Destinations(args) => {
            let (api_key, gateway_url) = match load_runtime_credentials(&paths) {
                Ok(pair) => pair,
                Err(msg) => {
                    let is_json = matches!(
                        args.action,
                        DestinationsCommand::Add { json: true, .. }
                            | DestinationsCommand::Verify { json: true, .. }
                            | DestinationsCommand::List { json: true }
                            | DestinationsCommand::Remove { json: true, .. }
                    );
                    return emit_simple_error(
                        ExitCode::Unavailable,
                        "credentials_missing",
                        &msg,
                        is_json,
                    );
                }
            };
            match args.action {
                DestinationsCommand::Add { url, label, json } => {
                    run_destinations_add(&gateway_url, api_key.as_str(), &url, label, json)
                }
                DestinationsCommand::Verify {
                    destination_id,
                    json,
                } => run_destinations_verify(&gateway_url, api_key.as_str(), &destination_id, json),
                DestinationsCommand::List { json } => {
                    run_destinations_list(&gateway_url, api_key.as_str(), json)
                }
                DestinationsCommand::Remove {
                    destination_id,
                    json,
                } => run_destinations_remove(&gateway_url, api_key.as_str(), &destination_id, json),
            }
        }
        Command::Watch(args) => {
            let repo = match resolve_repo(args.repo.as_deref()) {
                Ok(r) => r,
                Err(msg) => {
                    return emit_usage_error(
                        args.repo.as_deref().unwrap_or(""),
                        "watch",
                        msg,
                        args.json,
                    );
                }
            };
            let spec = match build_watch_spec(&args, repo.clone()) {
                Ok(s) => s,
                Err(msg) => return emit_usage_error(&repo, "watch", msg, args.json),
            };
            execute_subscription(
                &paths,
                SubscriptionSpec::Watch(Box::new(spec)),
                args.since,
                args.no_mux,
                args.progress,
                args.json,
                args.inbox_file.as_deref(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn embeds_skill_and_all_seven_doc_topics() {
        assert!(docs::EMBEDDED_SKILL_MD.contains("name: wfg"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("headSha"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("windowEndCursor"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("wait-for-git"));
        assert!(docs::EMBEDDED_SKILL_MD.contains("CHANGES_REQUESTED"));
        let expected_urls = [
            ("overview", "https://waitforgit.dev/docs/"),
            ("pr", "https://waitforgit.dev/docs/cli/#pr"),
            ("run", "https://waitforgit.dev/docs/cli/#run"),
            ("watch", "https://waitforgit.dev/docs/continuous-watch/"),
            ("self-hosting", "https://waitforgit.dev/docs/self-hosting/"),
            ("security", "https://waitforgit.dev/docs/security/"),
            ("exit-codes", "https://waitforgit.dev/docs/cli/#exit-codes"),
        ];
        for (slug, expected_url) in expected_urls {
            let topic = find_topic(slug).unwrap_or_else(|| panic!("missing doc topic {slug}"));
            assert_eq!(topic.url, expected_url);
            assert!(!topic.content.is_empty());
        }
        assert_eq!(find_topic("setup").expect("setup alias").slug, "overview");
        assert_eq!(find_topic("cli").expect("cli alias").slug, "pr");
        assert_eq!(
            find_topic("continuous-watch")
                .expect("continuous-watch alias")
                .slug,
            "watch"
        );
        assert!(find_topic("nonexistent").is_none());
    }

    #[test]
    fn builds_sovereign_manifest_and_camel_case_mux_status_and_removes_empty_skill_dirs() {
        let manifest = build_sovereign_manifest_json("https://api.example.com");
        assert_eq!(manifest["public"], false);
        assert_eq!(
            manifest["hook_attributes"]["url"],
            "https://api.example.com/webhooks/github"
        );
        assert_eq!(
            manifest["redirect_url"],
            "https://api.example.com/v1/auth/github/callback"
        );
        let perms = manifest["default_permissions"]
            .as_object()
            .expect("permissions object");
        assert_eq!(perms.len(), 9);
        assert!(perms.get("contents").is_none());
        assert_eq!(
            perms.get("merge_queues").and_then(|v| v.as_str()),
            Some("read")
        );
        assert_eq!(
            perms.get("repository_advisories").and_then(|v| v.as_str()),
            Some("read")
        );
        assert!(perms.values().all(|v| v.as_str() == Some("read")));

        let status = MuxResponse::Status {
            pid: 42,
            uptime_secs: 7,
            active_waiters: 2,
            primary_connected: true,
            rotation_count: 1,
            reconnect_count: 0,
            socket_path: "/tmp/wfg.sock".to_owned(),
        };
        let encoded = serde_json::to_value(&status).expect("serialize status");
        assert_eq!(encoded["uptimeSecs"], 7);
        assert_eq!(encoded["activeWaiters"], 2);
        assert_eq!(encoded["primaryConnected"], true);
        assert_eq!(encoded["rotationCount"], 1);
        assert_eq!(encoded["reconnectCount"], 0);
        assert_eq!(encoded["socketPath"], "/tmp/wfg.sock");

        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);
        let _ = install_skill_files(&paths);
        let (removed, skipped) = uninstall_files(&paths, true);
        assert!(skipped.is_empty());
        assert!(removed.iter().any(|p| p.ends_with(".agents/skills/wfg")));
        assert!(removed.iter().any(|p| p.ends_with(".claude/skills/wfg")));
        assert!(!home.join(".agents/skills/wfg").exists());
        assert!(!home.join(".claude/skills/wfg").exists());
    }

    #[test]
    fn skill_install_and_release_since_flags_parse_cleanly() {
        let cli = Cli::try_parse_from(["wfg", "skill", "--install", "--json"])
            .expect("parse skill --install");
        match cli.command {
            Command::Skill(args) => {
                assert!(args.install);
                assert!(args.json);
            }
            _ => panic!("expected Skill"),
        }

        let cli = Cli::try_parse_from([
            "wfg",
            "release",
            "v1.0.0",
            "--repo",
            "owner/repo",
            "--since",
            "seq_42",
        ])
        .expect("parse release --since");
        match cli.command {
            Command::Release(args) => {
                assert_eq!(args.tag.as_deref(), Some("v1.0.0"));
                assert_eq!(args.since.as_deref(), Some("seq_42"));
            }
            _ => panic!("expected Release"),
        }

        let cli = Cli::try_parse_from([
            "wfg",
            "setup",
            "--self-hosted",
            "--own-app",
            "--print-manifest",
            "--gateway-url",
            "https://api.example.com",
        ])
        .expect("parse setup --print-manifest");
        match cli.command {
            Command::Setup(args) => {
                assert!(args.self_hosted);
                assert!(args.own_app);
                assert!(args.print_manifest);
            }
            _ => panic!("expected Setup"),
        }

        let cli =
            Cli::try_parse_from(["wfg", "deploy", "--repo", "owner/repo", "--since", "seq_12"])
                .expect("parse deploy --since");
        match cli.command {
            Command::Deploy(args) => assert_eq!(args.since.as_deref(), Some("seq_12")),
            _ => panic!("expected Deploy"),
        }
    }

    #[test]
    fn enforces_manifest_origin_issue_labels_bounds_dedup_and_env_key_validation() {
        assert_eq!(
            validate_strict_manifest_origin("https://api.example.com/").expect("valid origin"),
            "https://api.example.com"
        );
        for bad in [
            "http://api.example.com",
            "wss://api.example.com",
            "https://api.example.com/sub",
            "https://api.example.com:8443",
            "https://api.example.com?a=1",
            "https://api.example.com#frag",
            "https://user@api.example.com",
        ] {
            assert!(
                validate_strict_manifest_origin(bad).is_err(),
                "expected reject for {bad}"
            );
        }

        let manifest = build_sovereign_manifest_json("https://api.example.com");
        let events: Vec<&str> = manifest["default_events"]
            .as_array()
            .expect("events array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(events.len(), 14);
        assert!(!events.contains(&"release"));
        for required in [
            "issues",
            "deployment_protection_rule",
            "repository_advisory",
        ] {
            assert!(
                events.contains(&required),
                "manifest missing event {required}"
            );
        }

        let empty_label = Cli::try_parse_from(["wfg", "issue", "7", "--on", "label"])
            .expect("parse empty issue label");
        if let Command::Issue(args) = empty_label.command {
            assert!(build_issue_spec(&args, "owner/repo".to_owned()).is_err());
        }
        let mixed_label = Cli::try_parse_from([
            "wfg",
            "issue",
            "7",
            "--on",
            "label",
            "--added",
            "a",
            "--removed",
            "b",
        ])
        .expect("parse mixed issue label");
        if let Command::Issue(args) = mixed_label.command {
            assert!(build_issue_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let dup_prs = Cli::try_parse_from(["wfg", "pr", "--prs", "5,3,5,3,7"]).expect("parse");
        if let Command::Pr(args) = dup_prs.command {
            let spec = build_pr_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.pr_numbers, vec![5, 3, 7]);
        }

        let too_many_prs = (1..=65)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let over_prs = Cli::try_parse_from(["wfg", "pr", "--prs", &too_many_prs]).expect("parse");
        if let Command::Pr(args) = over_prs.command {
            assert!(build_pr_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let mut watch_args = vec!["wfg", "watch", "--repo", "owner/repo", "--prs", "4,4,9"];
        let dup_watch = Cli::try_parse_from(&watch_args).expect("parse");
        if let Command::Watch(args) = dup_watch.command {
            let spec = build_watch_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.prs, vec![4, 9]);
        }
        for _ in 0..17 {
            watch_args.push("--urgent-on");
            watch_args.push("pull_request.closed");
        }
        let over_urgent = Cli::try_parse_from(&watch_args).expect("parse");
        if let Command::Watch(args) = over_urgent.command {
            assert!(build_watch_spec(&args, "owner/repo".to_owned()).is_err());
        }
        let over_wakes = Cli::try_parse_from([
            "wfg",
            "watch",
            "--repo",
            "owner/repo",
            "--max-wakes-per-hour",
            "3601",
        ])
        .expect("parse");
        if let Command::Watch(args) = over_wakes.command {
            assert!(build_watch_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);
        let (ok_bad, msg_bad) =
            config::check_config_permissions_with_env_key(&paths, Some("ghp_not_allowed"));
        assert!(!ok_bad);
        assert!(msg_bad.contains("invalid WFG_API_KEY"));
        let (ok_good, _) =
            config::check_config_permissions_with_env_key(&paths, Some("wfg_valid_key_123"));
        assert!(ok_good);
        let (ok_none, msg_none) = config::check_config_permissions_with_env_key(&paths, None);
        assert!(!ok_none);
        assert!(msg_none.contains("not configured"));
    }

    #[test]
    fn parses_pr_subcommand_forms_and_rejects_zero_ids_and_conflicting_flags() {
        let cli = Cli::try_parse_from(["wfg", "pr", "42"]).expect("pr 42");
        if let Command::Pr(args) = cli.command {
            let spec = build_pr_spec(&args, "owner/repo".to_owned()).expect("spec");
            assert_eq!(spec.target, WaitTarget::Pr(PrMode::Ready));
            assert_eq!(spec.pr_numbers, vec![42]);
        } else {
            panic!("expected Pr");
        }

        let cli = Cli::try_parse_from(["wfg", "pr", "--prs", "0"]).expect("parse prs 0");
        if let Command::Pr(args) = cli.command {
            assert!(build_pr_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let cli = Cli::try_parse_from(["wfg", "run"]).expect("parse empty run");
        if let Command::Run(args) = cli.command {
            assert!(build_run_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let cli = Cli::try_parse_from(["wfg", "run", "0"]).expect("parse run 0");
        if let Command::Run(args) = cli.command {
            assert!(build_run_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let cli = Cli::try_parse_from(["wfg", "issue", "0"]).expect("parse issue 0");
        if let Command::Issue(args) = cli.command {
            assert!(build_issue_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let cli = Cli::try_parse_from(["wfg", "watch", "--stream", "--exit-on-batch"])
            .expect("parse conflict");
        if let Command::Watch(args) = cli.command {
            assert!(build_watch_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let cli = Cli::try_parse_from(["wfg", "watch", "--max-wakes-per-hour", "0"])
            .expect("parse zero wakes");
        if let Command::Watch(args) = cli.command {
            assert!(build_watch_spec(&args, "owner/repo".to_owned()).is_err());
        }

        let dir = tempfile::TempDir::new().expect("tempdir");
        let list_path = dir.path().join("prs.txt");
        fs::write(&list_path, "# comment\n10, 11\n12 # inline\n").expect("write");
        let parsed = parse_prs_file(list_path.to_str().expect("utf8")).expect("parse prs file");
        assert_eq!(parsed, vec![10, 11, 12]);
    }

    #[test]
    fn refuses_symlink_inbox_file_before_waiting() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let target = dir.path().join("real.jsonl");
        fs::write(&target, b"").expect("write");
        let link = dir.path().join("inbox.jsonl");
        symlink(&target, &link).expect("symlink");

        let cli = Cli::try_parse_from([
            "wfg",
            "watch",
            "--repo",
            "owner/repo",
            "--inbox-file",
            link.to_str().expect("utf8"),
        ])
        .expect("parse");
        if let Command::Watch(args) = cli.command {
            assert!(build_watch_spec(&args, "owner/repo".to_owned()).is_err());
        }
    }

    #[test]
    fn saves_0600_creds_redacts_debug_and_refuses_ancestor_symlinks() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);

        let ghu_creds = Credentials {
            api_key: "ghu_should_never_persist".to_owned(),
            gateway_url: DEFAULT_GATEWAY_URL.to_owned(),
            key_id: None,
            login: None,
            mode: Some("hosted".to_owned()),
        };
        assert!(save_credentials_file(&paths, &ghu_creds).is_err());

        let good_creds = Credentials {
            api_key: "wfg_example_key_123".to_owned(),
            gateway_url: DEFAULT_GATEWAY_URL.to_owned(),
            key_id: Some("k1".to_owned()),
            login: Some("octocat".to_owned()),
            mode: Some("hosted".to_owned()),
        };
        assert!(!format!("{good_creds:?}").contains("wfg_example_key_123"));
        save_credentials_file(&paths, &good_creds).expect("save ok");
        let meta = fs::symlink_metadata(&paths.credentials_path).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Symlink ancestor directory `.claude/skills` -> decoy dir.
        let decoy_dir = dir.path().join("decoy_skills");
        fs::create_dir_all(decoy_dir.join("wfg")).expect("mkdir decoy");
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir).expect("mkdir .claude");
        symlink(&decoy_dir, claude_dir.join("skills")).expect("symlink ancestor");

        let outcomes = install_skill_files(&paths);
        assert_eq!(outcomes[0].state, SkillState::Current);
        assert_eq!(outcomes[1].state, SkillState::Symlinked);
        assert!(!decoy_dir.join("wfg").join("SKILL.md").exists());

        let drift = check_skill_drift(&paths);
        assert_eq!(drift[1].state, SkillState::Symlinked);

        let (removed, skipped) = uninstall_files(&paths, true);
        assert!(
            removed
                .iter()
                .any(|p| p.ends_with(".agents/skills/wfg/SKILL.md"))
        );
        assert!(removed.iter().any(|p| p.ends_with("credentials.json")));
        assert!(decoy_dir.join("wfg").exists());
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn doctor_detects_skill_drift_and_scro_env() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let home = dir.path().join("home");
        let xdg = home.join(".config");
        let paths = HostPaths::from_roots(&home, &xdg);

        let scro_env = xdg.join("scro").join("env");
        fs::create_dir_all(scro_env.parent().expect("parent")).expect("mkdir");
        fs::write(&scro_env, "# scro marker\n").expect("write");
        assert!(detect_scro(&paths).detected);

        let _ = install_skill_files(&paths);
        assert!(
            check_skill_drift(&paths)
                .iter()
                .all(|o| o.state == SkillState::Current)
        );

        fs::write(&paths.agents_skill_path, "drifted").expect("drift");
        let drift = check_skill_drift(&paths);
        assert_eq!(drift[0].state, SkillState::Drifted);
        assert_eq!(drift[1].state, SkillState::Current);
    }

    #[test]
    fn parses_quiet_flag_pr_quiet_mode_and_explain_urls() {
        let cli = Cli::try_parse_from(["wfg", "pr", "42", "quiet", "--repo", "acme/app"])
            .expect("parse pr quiet");
        let Command::Pr(args) = cli.command else {
            panic!("expected Pr command");
        };
        let spec = build_pr_spec(&args, "acme/app".to_owned()).expect("default quiet spec");
        assert_eq!(spec.target, WaitTarget::Pr(PrMode::Quiet));
        assert_eq!(
            spec.quiet,
            vec![QuietReq {
                stream: QuietStream::Review,
                seconds: 120
            }]
        );

        let dup_cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "ready",
            "--quiet",
            "review=1m",
            "--quiet",
            "review=2m",
        ])
        .expect("parse dup quiet");
        let Command::Pr(dup_args) = dup_cli.command else {
            panic!("expected Pr command");
        };
        assert!(build_pr_spec(&dup_args, "acme/app".to_owned()).is_err());

        let bad_mode_cli =
            Cli::try_parse_from(["wfg", "pr", "42", "comment", "--quiet", "review=1m"])
                .expect("parse invalid mode quiet");
        let Command::Pr(bad_mode_args) = bad_mode_cli.command else {
            panic!("expected Pr command");
        };
        assert!(build_pr_spec(&bad_mode_args, "acme/app".to_owned()).is_err());

        let pr_explain_cli = Cli::try_parse_from([
            "wfg", "pr", "42", "explain", "--repo", "acme/app", "--ignore", "Gate: *", "--json",
        ])
        .expect("parse pr explain");
        let Command::Pr(pr_explain_args) = pr_explain_cli.command else {
            panic!("expected Pr command");
        };
        assert!(is_pr_explain_invocation(&pr_explain_args));
        let explain_args =
            build_explain_args_from_pr(&pr_explain_args).expect("build explain args");
        assert_eq!(explain_args.pr, Some(42));
        assert!(explain_args.json);

        let url = build_explain_url(
            "https://api.waitforgit.dev/",
            "acme/app",
            Some(42),
            Some("abc123"),
            &["Gate: *".to_owned()],
            Some(&QuietReq {
                stream: QuietStream::Review,
                seconds: 120,
            }),
        );
        assert_eq!(
            url,
            "https://api.waitforgit.dev/v1/state?repo=acme%2Fapp&pr=42&head=abc123&ignore=Gate%3A%20%2A&quiet_stream=review&quiet_seconds=120"
        );
        assert_eq!(
            build_explain_url(
                "wss://api.waitforgit.dev/v1/connect",
                "acme/app",
                Some(42),
                None,
                &[],
                None,
            ),
            "https://api.waitforgit.dev/v1/state?repo=acme%2Fapp&pr=42"
        );
        assert_eq!(
            build_explain_url(
                "ws://127.0.0.1:8787/v1/connect/",
                "acme/app",
                None,
                None,
                &[],
                None,
            ),
            "http://127.0.0.1:8787/v1/state?repo=acme%2Fapp"
        );

        let multi_pr_explain =
            Cli::try_parse_from(["wfg", "pr", "explain", "--prs", "1,2"]).expect("parse");
        let Command::Pr(multi_args) = multi_pr_explain.command else {
            panic!("expected Pr command");
        };
        assert!(build_explain_args_from_pr(&multi_args).is_err());
    }

    #[test]
    fn parses_composite_pr_expr_chain_shorthand_and_rejects_bogus() {
        let cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            r#"ci green except "Gate: *" and threads resolved"#,
            "--repo",
            "acme/app",
        ])
        .expect("parse pr expr");
        let Command::Pr(pr_args) = cli.command else {
            panic!("expected Pr command");
        };
        let spec = build_pr_spec(&pr_args, "acme/app".to_owned()).expect("build composite");
        assert_eq!(spec.target, WaitTarget::Composite);
        assert_eq!(spec.pr_numbers, vec![42]);

        let chain_cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "chain",
            "ci green then comment new",
            "--repo",
            "acme/app",
        ])
        .expect("parse pr chain");
        let Command::Pr(chain_args) = chain_cli.command else {
            panic!("expected Pr command");
        };
        let chain_spec = build_pr_spec(&chain_args, "acme/app".to_owned()).expect("build chain");
        assert_eq!(chain_spec.target, WaitTarget::Composite);

        let bogus_cli = Cli::try_parse_from(["wfg", "pr", "42", "bogus", "--repo", "acme/app"])
            .expect("parse pr bogus");
        let Command::Pr(bogus_args) = bogus_cli.command else {
            panic!("expected Pr command");
        };
        assert!(build_pr_spec(&bogus_args, "acme/app".to_owned()).is_err());

        let rewritten = preprocess_argv(vec![
            "wfg".to_owned(),
            "pr 10 merged and pr 11 mergeable".to_owned(),
            "--repo".to_owned(),
            "acme/app".to_owned(),
        ]);
        assert_eq!(rewritten[1], "expr");
        let expr_cli = Cli::try_parse_from(rewritten).expect("parse rewritten shorthand");
        assert!(matches!(expr_cli.command, Command::Expr(_)));

        let not_rewritten = preprocess_argv(vec!["wfg".to_owned(), "bogus".to_owned()]);
        assert_eq!(not_rewritten[1], "bogus");
        assert!(Cli::try_parse_from(not_rewritten).is_err());

        // Incompatible flags rejected in composite mode.
        let bad_flag_cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "ci green and threads resolved",
            "--fail-fast",
            "--repo",
            "acme/app",
        ])
        .expect("parse");
        let Command::Pr(bad_flag_args) = bad_flag_cli.command else {
            panic!("expected Pr command");
        };
        assert!(build_pr_spec(&bad_flag_args, "acme/app".to_owned()).is_err());

        let bad_cancel_cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "ci green and threads resolved",
            "--cancel-grace",
            "30s",
            "--repo",
            "acme/app",
        ])
        .expect("parse");
        let Command::Pr(bad_cancel_args) = bad_cancel_cli.command else {
            panic!("expected Pr command");
        };
        assert!(build_pr_spec(&bad_cancel_args, "acme/app".to_owned()).is_err());

        assert!(
            build_composite_spec(
                "pr 10 merged and pr 11 mergeable",
                None,
                Some(String::new()),
                false,
                None,
                "1h",
                "acme/app".to_owned(),
            )
            .is_err()
        );
        assert!(
            build_composite_spec(
                "pr 10 merged and pr 11 mergeable",
                None,
                Some("abc123".to_owned()),
                false,
                None,
                "1h",
                "acme/app".to_owned(),
            )
            .is_err()
        );
    }

    #[test]
    fn parses_custom_command_and_chain_subcommands() {
        let reg_cli = Cli::try_parse_from([
            "wfg",
            "register",
            "request-review",
            "--scope",
            "repo",
            "--param",
            "reviewer",
            "--description",
            "Request review label",
            "label add $reviewer",
        ])
        .expect("parse register");
        assert!(matches!(reg_cli.command, Command::Register(_)));

        let unreg_cli =
            Cli::try_parse_from(["wfg", "unregister", "request-review", "--scope", "repo"])
                .expect("parse unregister");
        assert!(matches!(unreg_cli.command, Command::Unregister(_)));

        let cmds_cli = Cli::try_parse_from(["wfg", "commands", "--json"]).expect("parse commands");
        assert!(matches!(cmds_cli.command, Command::Commands(_)));

        let desc_cli =
            Cli::try_parse_from(["wfg", "describe", "request-review", "--json"]).expect("describe");
        assert!(matches!(desc_cli.command, Command::Describe(_)));

        let exp_cli = Cli::try_parse_from([
            "wfg",
            "expand",
            "request-review",
            "review-bot",
            "--pr",
            "42",
            "--json",
        ])
        .expect("parse expand");
        assert!(matches!(exp_cli.command, Command::Expand(_)));

        let val_cli = Cli::try_parse_from(["wfg", "validate", "--json"]).expect("parse validate");
        assert!(matches!(val_cli.command, Command::Validate(_)));

        let trust_cli =
            Cli::try_parse_from(["wfg", "trust", "--revoke", "--json"]).expect("parse trust");
        assert!(matches!(trust_cli.command, Command::Trust(_)));

        let chain_cli = Cli::try_parse_from([
            "wfg",
            "chain",
            "ci green then label add ready",
            "--pr",
            "42",
            "--dry-run",
            "--json",
        ])
        .expect("parse chain");
        assert!(matches!(chain_cli.command, Command::Chain(_)));

        let pr_cmd_cli = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "request-review",
            "review-bot",
            "--dry-run",
            "--repo",
            "acme/app",
        ])
        .expect("parse pr custom command");
        assert!(matches!(pr_cmd_cli.command, Command::Pr(_)));

        // Single-word enqueue/wake accepted by should_parse_pr_second_as_expr.
        assert!(should_parse_pr_second_as_expr("enqueue"));
        assert!(should_parse_pr_second_as_expr("wake"));
        assert!(!should_parse_pr_second_as_expr("bogus"));

        // `wfg pr 42 explain --dry-run` and `--repo-root` rejected by build_explain_args_from_pr.
        let explain_dry_cli =
            Cli::try_parse_from(["wfg", "pr", "42", "explain", "--dry-run"]).expect("parse");
        if let Command::Pr(a) = explain_dry_cli.command {
            assert!(build_explain_args_from_pr(&a).is_err());
        }
        let explain_root_cli =
            Cli::try_parse_from(["wfg", "pr", "42", "explain", "--repo-root", "."]).expect("parse");
        if let Command::Pr(a) = explain_root_cli.command {
            assert!(build_explain_args_from_pr(&a).is_err());
        }

        // uninstall --purge removes commands.yaml, trusted-repos.json, intents.json, and state_dir.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let paths = HostPaths::from_roots_with_state(
            &dir.path().join("home"),
            &dir.path().join("xdg_cfg"),
            &dir.path().join("xdg_state"),
        );
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&paths.config_dir).expect("mkdir cfg");
        fs::set_permissions(&paths.config_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod cfg 0700");
        fs::create_dir_all(&paths.state_dir).expect("mkdir state");
        fs::set_permissions(&paths.state_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod state 0700");
        fs::write(&paths.commands_path, "commands: {}\n").expect("write cmds");
        fs::write(&paths.trusted_repos_path, "{}").expect("write trust");
        fs::write(paths.config_dir.join("trusted-repos.json.lock"), "").expect("write trust lock");
        fs::write(&paths.intents_path, "{}").expect("write intents");
        fs::write(paths.state_dir.join("intents.json.lock"), "").expect("write intents lock");
        let (removed, skipped) = uninstall_files(&paths, true);
        assert!(skipped.is_empty());
        assert!(!paths.commands_path.exists());
        assert!(!paths.trusted_repos_path.exists());
        assert!(!paths.intents_path.exists());
        assert!(!paths.state_dir.exists());
        assert!(!removed.is_empty());
    }

    #[test]
    fn detached_waits_inbox_and_destinations_cli_parsing() {
        let pr_detach = Cli::try_parse_from([
            "wfg",
            "pr",
            "42",
            "ready",
            "--repo",
            "acme/widget",
            "--detach",
            "--destination",
            "dst_1",
            "--intent-id",
            "intent-1",
            "--label",
            "pr42",
            "--until-action",
            "--json",
        ])
        .expect("parse pr detach");
        if let Command::Pr(a) = pr_detach.command {
            let opts = a.common.detach_options(a.until_action);
            assert!(opts.validate().is_ok());
            assert!(opts.detach);
            assert!(opts.until_action);
            assert_eq!(opts.destination.as_deref(), Some("dst_1"));
            assert_eq!(opts.intent_id.as_deref(), Some("intent-1"));
            assert_eq!(opts.label.as_deref(), Some("pr42"));
        } else {
            panic!("expected Command::Pr");
        }

        let chain_detach = Cli::try_parse_from([
            "wfg",
            "chain",
            "ci_green then label add ready",
            "--pr",
            "42",
            "--repo",
            "acme/widget",
            "--detach",
            "--until-action",
        ])
        .expect("parse chain detach");
        if let Command::Chain(a) = chain_detach.command {
            assert!(a.common.detach);
            assert!(a.until_action);
        } else {
            panic!("expected Command::Chain");
        }

        assert!(
            Cli::try_parse_from([
                "wfg",
                "waits",
                "list",
                "--repo",
                "acme/widget",
                "--status",
                "active",
                "--json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "wfg",
                "waits",
                "cancel",
                "dw_1",
                "--repo",
                "acme/widget",
                "--json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "wfg",
                "inbox",
                "list",
                "--repo",
                "acme/widget",
                "--include-acked",
                "--json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "wfg",
                "inbox",
                "claim",
                "--repo",
                "acme/widget",
                "--consumer",
                "worker-1",
                "--lease",
                "30s",
                "--max-items",
                "5",
                "--wait-id",
                "dw_1",
                "--ack",
                "--json",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "wfg",
                "inbox",
                "ack",
                "inb_1",
                "--repo",
                "acme/widget",
                "--generation",
                "2",
                "--json",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "wfg",
                "destinations",
                "add",
                "https://hooks.example.org/wakeup",
                "--label",
                "Primary",
                "--json",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["wfg", "destinations", "verify", "dst_1", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["wfg", "destinations", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["wfg", "destinations", "remove", "dst_1", "--json"]).is_ok());
    }

    #[test]
    fn detach_refuses_mutating_plan_without_until_action_and_leading_mutation() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let paths = HostPaths::from_roots_with_state(
            &dir.path().join("home"),
            &dir.path().join("xdg_cfg"),
            &dir.path().join("xdg_state"),
        );
        let registry = CommandRegistry::default();
        let plan_wait_then_act =
            expand_expression(&registry, "ci green then label add ready", Some(42))
                .expect("expand wait then act");
        let code_no_flag = run_expanded_plan(
            &paths,
            &registry,
            &plan_wait_then_act,
            RunPlanParams {
                repo: "acme/widget",
                target_label: "pr#42:chain",
                head: None,
                follow_head: false,
                since: None,
                timeout_raw: "1h",
                dry_run: false,
                no_mux: true,
                progress: false,
                json: true,
                detach: DetachOptions {
                    detach: true,
                    until_action: false,
                    ..DetachOptions::default()
                },
            },
        );
        assert_eq!(
            code_no_flag,
            ProcessExitCode::from(ExitCode::UsageError.as_u8())
        );

        let plan_act_first =
            expand_expression(&registry, "label add ready", Some(42)).expect("expand act first");
        let code_act_first = run_expanded_plan(
            &paths,
            &registry,
            &plan_act_first,
            RunPlanParams {
                repo: "acme/widget",
                target_label: "pr#42:chain",
                head: None,
                follow_head: false,
                since: None,
                timeout_raw: "1h",
                dry_run: false,
                no_mux: true,
                progress: false,
                json: true,
                detach: DetachOptions {
                    detach: true,
                    until_action: true,
                    ..DetachOptions::default()
                },
            },
        );
        assert_eq!(
            code_act_first,
            ProcessExitCode::from(ExitCode::UsageError.as_u8())
        );

        let plan_multi_wait = expand_expression(
            &registry,
            "ci green then threads resolved then label add ready",
            Some(42),
        )
        .expect("expand two waits then action");
        let (prs, prefix_expr) = plan_multi_wait
            .leading_wait_prefix()
            .expect("expected leading wait prefix");
        assert_eq!(prs, vec![42]);
        match prefix_expr {
            wfg_proto::expr::CompositeExpr::Sequence { stages } => {
                assert_eq!(stages.len(), 2);
            }
            other => panic!("expected Sequence with 2 stages, got {other:?}"),
        }
        let first_action = plan_multi_wait.stages.iter().find_map(|stage| match stage {
            commands_registry::PlanStage::Action { action, .. } => Some(action.kind_str()),
            commands_registry::PlanStage::Wait { .. } => None,
        });
        assert_eq!(first_action, Some("label_add"));
    }
}
