use std::collections::BTreeMap;

use crate::parse::{format_cursor, glob_match, parse_cursor};
use crate::{
    CheckDigestEntry, ChecksSummary, CiUntil, CommentDigestEntry, DigestBatch, IssueEventMode,
    PrMode, Verdict, VerdictOutput, WaitSpec, WaitTarget, WatchSpec, WfgEvent,
};

fn normalize_marker(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("<!--")
        .and_then(|s| s.strip_suffix("-->"))
        .map(str::trim)
        .unwrap_or(trimmed)
}

fn matches_since(since: Option<&str>, event_seq: u64) -> bool {
    let Some(raw) = since else {
        return true;
    };
    match parse_cursor(raw) {
        Ok(cursor_seq) => event_seq > cursor_seq,
        Err(_) => true,
    }
}

fn matches_exclude_author(excluded: &[String], actor: Option<&str>) -> bool {
    let Some(login) = actor else {
        return true;
    };
    !excluded.iter().any(|ex| ex.eq_ignore_ascii_case(login))
}

fn matches_ignore(ignore: &[String], context: Option<&str>) -> bool {
    let Some(ctx) = context else {
        return false;
    };
    ignore.iter().any(|pat| glob_match(pat, ctx))
}

fn verdict_from_event(
    verdict: Verdict,
    spec: &WaitSpec,
    event: &WfgEvent,
    reason: Option<String>,
) -> VerdictOutput {
    VerdictOutput {
        verdict,
        exit_code: verdict.default_exit_code().as_u8(),
        repo: spec.repo.clone(),
        target: spec.target_label(),
        head_sha: event.head_sha.clone(),
        cursor: Some(format_cursor(event.seq)),
        failing_checks: if matches!(verdict, Verdict::CiFailed) {
            event.context.clone().into_iter().collect()
        } else if matches!(verdict, Verdict::Complete) && event.event == "wfg_verdict" {
            event
                .context
                .as_deref()
                .map(|ctx| {
                    ctx.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        pending_checks: Vec::new(),
        unresolved_threads: if matches!(verdict, Verdict::ThreadsOpen) {
            Some(1)
        } else {
            None
        },
        reason,
        url: event.url.clone(),
        next_hint: None,
        failure_hints: Vec::new(),
        decided_by: Vec::new(),
        clauses: Vec::new(),
        action_receipts: Vec::new(),
    }
}

/// Evaluate a single event against a `WaitSpec`, returning a terminal verdict when matched.
#[must_use]
pub fn evaluate_wait_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if !event.repo.eq_ignore_ascii_case(&spec.repo) {
        return None;
    }
    if !matches_since(spec.since.as_deref(), event.seq) {
        return None;
    }

    match spec.target {
        WaitTarget::Pr(mode) => evaluate_pr_event(spec, mode, event),
        WaitTarget::Run => evaluate_run_event(spec, event),
        WaitTarget::Status => evaluate_status_event(spec, event),
        WaitTarget::Issue(mode) => evaluate_issue_event(spec, mode, event),
        WaitTarget::Release => {
            if event.event != "release" {
                return None;
            }
            if let Some(tag) = &spec.tag {
                let candidate = event.marker.as_deref().or(event.context.as_deref());
                if !candidate.is_some_and(|c| glob_match(tag, c)) {
                    return None;
                }
            }
            Some(verdict_from_event(
                Verdict::Complete,
                spec,
                event,
                event.action.clone(),
            ))
        }
        WaitTarget::Deploy => {
            if event.event != "deployment_status"
                && event.event != "deployment"
                && event.event != "deployment_protection_rule"
            {
                return None;
            }
            if let Some(env) = &spec.environment
                && event.context.as_deref() != Some(env.as_str())
            {
                return None;
            }
            if let Some(sha) = &spec.sha
                && event.head_sha.as_deref() != Some(sha.as_str())
            {
                return None;
            }
            if event.event == "deployment_protection_rule" {
                return Some(verdict_from_event(
                    Verdict::PendingDeployment,
                    spec,
                    event,
                    event.action.clone().or_else(|| event.state.clone()),
                ));
            }
            match event.state.as_deref() {
                Some("success") => Some(verdict_from_event(Verdict::Deployed, spec, event, None)),
                Some("failure") | Some("error") => Some(verdict_from_event(
                    Verdict::CiFailed,
                    spec,
                    event,
                    event.state.clone(),
                )),
                Some("waiting") | Some("pending_approval") | Some("requested") => {
                    Some(verdict_from_event(
                        Verdict::PendingDeployment,
                        spec,
                        event,
                        event.state.clone(),
                    ))
                }
                Some("pending") => None,
                _ => None,
            }
        }
        WaitTarget::Event => {
            let key = spec.event_key.as_deref().unwrap_or("*");
            let candidate = match &event.action {
                Some(action) => format!("{}.{action}", event.event),
                None => event.event.clone(),
            };
            if glob_match(key, &candidate) || glob_match(key, &event.event) {
                Some(verdict_from_event(
                    Verdict::EventMatched,
                    spec,
                    event,
                    Some(candidate),
                ))
            } else {
                None
            }
        }
        WaitTarget::Composite => None,
    }
}

fn label_matches_filters(action: &str, label: &str, added: &[String], removed: &[String]) -> bool {
    let wildcard = added.is_empty() && removed.is_empty();
    match action {
        "labeled" => wildcard || added.iter().any(|l| l == label),
        "unlabeled" => wildcard || removed.iter().any(|l| l == label),
        _ => false,
    }
}

fn evaluate_pr_event(spec: &WaitSpec, mode: PrMode, event: &WfgEvent) -> Option<VerdictOutput> {
    if !spec.pr_numbers.is_empty()
        && !event
            .pr_numbers
            .iter()
            .any(|pr| spec.pr_numbers.contains(pr))
    {
        return None;
    }

    if let Some(pinned_head) = &spec.head
        && !spec.follow_head
        && let Some(event_sha) = &event.head_sha
        && event_sha != pinned_head
    {
        if event.event == "pull_request" && event.action.as_deref() == Some("synchronize") {
            return Some(verdict_from_event(
                Verdict::Superseded,
                spec,
                event,
                Some(format!("head moved from {pinned_head} to {event_sha}")),
            ));
        }
        if matches!(event.event.as_str(), "check_run" | "check_suite" | "status") {
            return None;
        }
    }

    match mode {
        PrMode::Ready | PrMode::Ci => {
            if matches_ignore(&spec.ignore, event.context.as_deref()) {
                return None;
            }
            if event.event == "pull_request" && event.action.as_deref() == Some("closed") {
                let verdict = if event.state.as_deref() == Some("merged") {
                    Verdict::Merged
                } else {
                    Verdict::ClosedUnmerged
                };
                return Some(verdict_from_event(
                    verdict,
                    spec,
                    event,
                    event.state.clone(),
                ));
            }
            if event.event == "check_run" || event.event == "check_suite" {
                match event.conclusion.as_deref() {
                    Some("failure")
                    | Some("timed_out")
                    | Some("action_required")
                    | Some("startup_failure") => {
                        if matches!(spec.until, CiUntil::Complete) && !spec.fail_fast {
                            return None;
                        }
                        return Some(verdict_from_event(
                            Verdict::CiFailed,
                            spec,
                            event,
                            event.conclusion.clone(),
                        ));
                    }
                    Some("success") => {
                        if matches!(spec.until, CiUntil::Complete) || !spec.quiet.is_empty() {
                            return None;
                        }
                        if !spec.await_check.is_empty()
                            && !event.context.as_deref().is_some_and(|ctx| {
                                spec.await_check.iter().any(|pat| glob_match(pat, ctx))
                            })
                        {
                            return None;
                        }
                        let v = if mode == PrMode::Ready {
                            Verdict::Ready
                        } else {
                            Verdict::Green
                        };
                        return Some(verdict_from_event(v, spec, event, None));
                    }
                    _ => return None,
                }
            }
            if event.event == "wfg_verdict" {
                return match event.state.as_deref() {
                    Some("CONFLICTING") => Some(verdict_from_event(
                        Verdict::Conflicting,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    Some("THREADS_OPEN") if !spec.allow_threads => Some(verdict_from_event(
                        Verdict::ThreadsOpen,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    Some("COMPLETE") if spec.quiet.is_empty() => Some(verdict_from_event(
                        Verdict::Complete,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    Some("READY") if spec.quiet.is_empty() => Some(verdict_from_event(
                        Verdict::Ready,
                        spec,
                        event,
                        event.marker.clone(),
                    )),
                    _ => None,
                };
            }
            None
        }
        PrMode::Review => {
            if event.event != "pull_request_review" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            if let Some(reviewer) = &spec.reviewer
                && event.actor.as_deref().map(str::to_ascii_lowercase)
                    != Some(reviewer.to_ascii_lowercase())
            {
                return None;
            }
            if let Some(marker) = &spec.marker {
                let needle = normalize_marker(marker);
                let matched = event
                    .marker
                    .as_deref()
                    .is_some_and(|m| normalize_marker(m) == needle);
                if !matched {
                    return None;
                }
            }
            let verdict = match event.state.as_deref() {
                Some("changes_requested") => Verdict::ChangesRequested,
                _ => Verdict::Reviewed,
            };
            Some(verdict_from_event(
                verdict,
                spec,
                event,
                event.state.clone(),
            ))
        }
        PrMode::Comment => {
            if event.event != "issue_comment" && event.event != "pull_request_review_comment" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            if let Some(marker) = &spec.marker {
                let needle = normalize_marker(marker);
                let matched = event
                    .marker
                    .as_deref()
                    .is_some_and(|m| normalize_marker(m) == needle);
                if !matched {
                    return None;
                }
            }
            Some(verdict_from_event(
                Verdict::Commented,
                spec,
                event,
                event.actor.clone(),
            ))
        }
        PrMode::Label => {
            if event.event != "pull_request" {
                return None;
            }
            let action = event.action.as_deref()?;
            let label = event.label.as_deref()?;
            if label_matches_filters(action, label, &spec.added, &spec.removed) {
                let sign = if action == "labeled" { "+" } else { "-" };
                return Some(verdict_from_event(
                    Verdict::LabelMatched,
                    spec,
                    event,
                    Some(format!("{sign}{label}")),
                ));
            }
            None
        }
        PrMode::Queue => {
            if event.event == "merge_group" || event.event == "pull_request" {
                return match event.action.as_deref() {
                    Some("merged") => Some(verdict_from_event(Verdict::Merged, spec, event, None)),
                    Some("dequeued") => Some(verdict_from_event(
                        Verdict::Ejected,
                        spec,
                        event,
                        event.state.clone(),
                    )),
                    Some("closed") if event.state.as_deref() == Some("merged") => {
                        Some(verdict_from_event(Verdict::Merged, spec, event, None))
                    }
                    Some("closed") => Some(verdict_from_event(
                        Verdict::ClosedUnmerged,
                        spec,
                        event,
                        None,
                    )),
                    _ => None,
                };
            }
            None
        }
        PrMode::Closed => {
            if event.event != "pull_request" || event.action.as_deref() != Some("closed") {
                return None;
            }
            let verdict = if event.state.as_deref() == Some("merged") {
                Verdict::Merged
            } else {
                Verdict::ClosedUnmerged
            };
            Some(verdict_from_event(
                verdict,
                spec,
                event,
                event.state.clone(),
            ))
        }
        PrMode::Quiet => {
            if event.event == "pull_request" && event.action.as_deref() == Some("closed") {
                let verdict = if event.state.as_deref() == Some("merged") {
                    Verdict::Merged
                } else {
                    Verdict::ClosedUnmerged
                };
                return Some(verdict_from_event(
                    verdict,
                    spec,
                    event,
                    event.state.clone(),
                ));
            }
            None
        }
    }
}

fn evaluate_run_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if event.event != "workflow_run" {
        return None;
    }
    if let Some(run_id) = spec.run_id
        && event.run_id != Some(run_id)
    {
        return None;
    }
    if let Some(attempt) = spec.attempt
        && let Some(event_attempt) = event.run_attempt
    {
        if event_attempt > attempt {
            return Some(verdict_from_event(
                Verdict::Superseded,
                spec,
                event,
                Some(format!(
                    "run attempt moved from {attempt} to {event_attempt}"
                )),
            ));
        }
        if event_attempt < attempt {
            return None;
        }
    }
    if let Some(sha) = &spec.sha
        && event.head_sha.as_deref() != Some(sha.as_str())
    {
        return None;
    }
    if let Some(wf) = &spec.workflow
        && event.context.as_deref() != Some(wf.as_str())
    {
        return None;
    }
    if event.action.as_deref() != Some("completed") {
        return None;
    }
    match event.conclusion.as_deref() {
        Some("success") => Some(verdict_from_event(Verdict::Complete, spec, event, None)),
        Some("cancelled") if matches!(spec.until, CiUntil::Complete) => {
            Some(verdict_from_event(Verdict::Complete, spec, event, None))
        }
        Some(other) => Some(verdict_from_event(
            Verdict::CiFailed,
            spec,
            event,
            Some(other.to_owned()),
        )),
        None => Some(verdict_from_event(Verdict::Complete, spec, event, None)),
    }
}

fn evaluate_status_event(spec: &WaitSpec, event: &WfgEvent) -> Option<VerdictOutput> {
    if event.event != "status" {
        return None;
    }
    if let Some(sha) = &spec.sha
        && event.head_sha.as_deref() != Some(sha.as_str())
    {
        return None;
    }
    if let Some(ctx_pat) = &spec.context
        && !event
            .context
            .as_deref()
            .is_some_and(|c| glob_match(ctx_pat, c))
    {
        return None;
    }
    match event.state.as_deref() {
        Some("success") => Some(verdict_from_event(Verdict::Green, spec, event, None)),
        Some("failure") | Some("error") => Some(verdict_from_event(
            Verdict::CiFailed,
            spec,
            event,
            event.state.clone(),
        )),
        _ => None,
    }
}

fn evaluate_issue_event(
    spec: &WaitSpec,
    mode: IssueEventMode,
    event: &WfgEvent,
) -> Option<VerdictOutput> {
    if let Some(issue_no) = spec.issue_number
        && !event.pr_numbers.contains(&issue_no)
    {
        return None;
    }
    match mode {
        IssueEventMode::Comment => {
            if event.event != "issue_comment" {
                return None;
            }
            if !matches_exclude_author(&spec.exclude_author, event.actor.as_deref()) {
                return None;
            }
            Some(verdict_from_event(
                Verdict::Commented,
                spec,
                event,
                event.actor.clone(),
            ))
        }
        IssueEventMode::Label => {
            if event.event != "issues" {
                return None;
            }
            let action = event.action.as_deref()?;
            let label = event.label.as_deref()?;
            if label_matches_filters(action, label, &spec.added, &spec.removed) {
                return Some(verdict_from_event(
                    Verdict::LabelMatched,
                    spec,
                    event,
                    Some(format!("{action}:{label}")),
                ));
            }
            None
        }
        IssueEventMode::Closed => {
            if event.event == "issues" && event.action.as_deref() == Some("closed") {
                return Some(verdict_from_event(
                    Verdict::EventMatched,
                    spec,
                    event,
                    event.state.clone(),
                ));
            }
            None
        }
        IssueEventMode::Assigned => {
            if event.event == "issues" && event.action.as_deref() == Some("assigned") {
                return Some(verdict_from_event(
                    Verdict::EventMatched,
                    spec,
                    event,
                    event.actor.clone(),
                ));
            }
            None
        }
    }
}

/// Check whether an event is suppressed by `--ignore-bots` or `--ignore-self`.
#[must_use]
pub fn is_event_suppressed(spec: &WatchSpec, event: &WfgEvent) -> bool {
    if spec.ignore_bots && event.actor_is_bot {
        return true;
    }
    if spec.ignore_self
        && let Some(login) = spec.ignore_self_login.as_deref()
        && !login.is_empty()
        && login != "__self__"
        && event
            .actor
            .as_deref()
            .is_some_and(|actor| actor.eq_ignore_ascii_case(login))
    {
        return true;
    }
    false
}

/// Check whether a watch subscription accepts the given event.
#[must_use]
pub fn event_matches_watch(spec: &WatchSpec, event: &WfgEvent) -> bool {
    if !event.repo.eq_ignore_ascii_case(&spec.repo) {
        return false;
    }
    if !matches_since(spec.since.as_deref(), event.seq) {
        return false;
    }
    if is_event_suppressed(spec, event) {
        return false;
    }
    if !spec.prs.is_empty() && !event.pr_numbers.iter().any(|pr| spec.prs.contains(pr)) {
        return false;
    }
    true
}

/// Return matching `--urgent-on` patterns for the given event, including
/// shorthand predicates (`pr.conflicting`, `queue.ejected`, `deploy.approval_needed`)
/// and case-insensitive globs against `event`, `event.action`, `event:action`,
/// `action`, `state`, and `conclusion`.
#[must_use]
pub fn matching_urgent_triggers(spec: &WatchSpec, event: &WfgEvent) -> Vec<String> {
    if spec.urgent_on.is_empty() {
        return Vec::new();
    }
    let ev = event.event.to_ascii_lowercase();
    let action = event.action.as_deref().unwrap_or("").to_ascii_lowercase();
    let state = event.state.as_deref().unwrap_or("").to_ascii_lowercase();
    let conclusion = event
        .conclusion
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut triggers = Vec::new();
    for raw_predicate in &spec.urgent_on {
        let predicate = raw_predicate.trim().to_ascii_lowercase();
        if predicate.is_empty() {
            continue;
        }
        let matched = match predicate.as_str() {
            "queue.ejected" => {
                let normal_merge =
                    state == "merged" || conclusion == "merged" || action == "merged";
                (ev == "merge_group"
                    && !normal_merge
                    && (action == "destroyed" || state == "ejected" || conclusion == "ejected"))
                    || (ev == "queue" && action == "ejected")
                    || action == "ejected"
                    || state == "ejected"
            }
            "pr.conflicting" => {
                (ev == "pull_request" && (state == "conflicting" || action == "conflicting"))
                    || state == "conflicting"
                    || conclusion == "conflicting"
            }
            "deploy.approval_needed" => {
                (ev == "deployment_review" && (action == "requested" || state == "pending"))
                    || (ev == "deployment_status" && state == "waiting")
                    || (ev == "deployment_protection_rule" && action == "requested")
                    || state == "approval_needed"
            }
            _ => {
                let dot = if action.is_empty() {
                    String::new()
                } else {
                    format!("{ev}.{action}")
                };
                let colon = if action.is_empty() {
                    String::new()
                } else {
                    format!("{ev}:{action}")
                };
                [
                    ev.as_str(),
                    dot.as_str(),
                    colon.as_str(),
                    action.as_str(),
                    state.as_str(),
                    conclusion.as_str(),
                ]
                .into_iter()
                .filter(|candidate| !candidate.is_empty())
                .any(|candidate| glob_match(&predicate, candidate))
            }
        };
        if matched && !triggers.iter().any(|existing| existing == raw_predicate) {
            triggers.push(raw_predicate.clone());
        }
    }
    triggers
}

/// Check whether an event matches any `--urgent-on` pattern.
#[must_use]
pub fn is_urgent_event(spec: &WatchSpec, event: &WfgEvent) -> bool {
    !matching_urgent_triggers(spec, event).is_empty()
}

fn event_pr_scope_key(event: &WfgEvent) -> String {
    if event.pr_numbers.is_empty() {
        return "__branch__".to_owned();
    }
    let mut sorted = event.pr_numbers.clone();
    sorted.sort_unstable();
    sorted
        .into_iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn event_scopes(event: &WfgEvent) -> Vec<String> {
    if event.pr_numbers.is_empty() {
        vec!["__branch__".to_owned()]
    } else {
        event.pr_numbers.iter().map(|n| format!("pr:{n}")).collect()
    }
}

fn is_head_push_event(event: &WfgEvent) -> bool {
    event.event == "push"
        || (event.event == "pull_request" && event.action.as_deref() == Some("synchronize"))
}

fn summarize_checks(events: &[WfgEvent]) -> ChecksSummary {
    let mut entries: BTreeMap<String, CheckDigestEntry> = BTreeMap::new();
    for event in events {
        if !matches!(event.event.as_str(), "check_run" | "check_suite" | "status") {
            continue;
        }
        let name = event.context.clone().unwrap_or_else(|| event.event.clone());
        let pr_scope = event_pr_scope_key(event);
        let sha_key = event.head_sha.as_deref().unwrap_or("unknown");
        let key = format!("{pr_scope}::{sha_key}::{name}");
        entries
            .entry(key.clone())
            .and_modify(|entry| {
                entry.transitions = entry.transitions.saturating_add(1);
                if event.seq >= entry.seq {
                    entry.seq = event.seq;
                    entry.head_sha = event.head_sha.clone();
                    entry.state = event.state.clone();
                    entry.conclusion = event.conclusion.clone();
                    if event.url.is_some() {
                        entry.url = event.url.clone();
                    }
                }
            })
            .or_insert_with(|| CheckDigestEntry {
                key,
                name,
                head_sha: event.head_sha.clone(),
                state: event.state.clone(),
                conclusion: event.conclusion.clone(),
                seq: event.seq,
                transitions: 1,
                url: event.url.clone(),
            });
    }

    let mut summary = ChecksSummary::default();
    for entry in entries.into_values() {
        let outcome = entry
            .conclusion
            .as_deref()
            .or(entry.state.as_deref())
            .unwrap_or("");
        match outcome {
            "success" => summary.passed_count = summary.passed_count.saturating_add(1),
            "failure" | "error" | "timed_out" | "action_required" | "startup_failure" => {
                summary.failed_checks.push(entry.name.clone());
            }
            "cancelled" => summary.cancelled_count = summary.cancelled_count.saturating_add(1),
            "neutral" | "skipped" | "stale" => {
                summary.neutral_count = summary.neutral_count.saturating_add(1);
            }
            _ => summary.pending_count = summary.pending_count.saturating_add(1),
        }
        summary.checks.push(entry);
    }
    summary
}

fn summarize_comments(events: &[WfgEvent]) -> Vec<CommentDigestEntry> {
    let mut entries: BTreeMap<String, CommentDigestEntry> = BTreeMap::new();
    for event in events {
        if !matches!(
            event.event.as_str(),
            "issue_comment"
                | "pull_request_review_comment"
                | "pull_request_review"
                | "discussion_comment"
        ) {
            continue;
        }
        let pr_scope = event_pr_scope_key(event);
        let key = if let Some(url) = &event.url {
            format!("{}:{pr_scope}:{url}", event.event)
        } else if let Some(marker) = event
            .marker
            .as_deref()
            .map(normalize_marker)
            .filter(|m| !m.is_empty())
        {
            format!(
                "{}:{pr_scope}:{}:{marker}",
                event.event,
                event.actor.as_deref().unwrap_or("")
            )
        } else {
            format!(
                "{}:{pr_scope}:{}:{}",
                event.event,
                event.actor.as_deref().unwrap_or(""),
                event.delivery_id
            )
        };
        let is_edit = event.action.as_deref() == Some("edited");
        entries
            .entry(key.clone())
            .and_modify(|entry| {
                entry.transitions = entry.transitions.saturating_add(1);
                if is_edit {
                    entry.edit_count = entry.edit_count.saturating_add(1);
                }
                if event.seq >= entry.seq {
                    entry.seq = event.seq;
                    entry.actor = event.actor.clone();
                    entry.action = event.action.clone();
                    if event.marker.is_some() {
                        entry.marker = event.marker.clone();
                    }
                    if event.url.is_some() {
                        entry.url = event.url.clone();
                    }
                }
            })
            .or_insert_with(|| CommentDigestEntry {
                key,
                event: event.event.clone(),
                actor: event.actor.clone(),
                action: event.action.clone(),
                marker: event.marker.clone(),
                url: event.url.clone(),
                seq: event.seq,
                edit_count: u64::from(is_edit),
                transitions: 1,
            });
    }
    entries.into_values().collect()
}

fn collect_superseded_shas(events: &[WfgEvent], _latest_head_sha: Option<&str>) -> Vec<String> {
    let mut latest_by_scope: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for event in events {
        if !is_head_push_event(event) {
            continue;
        }
        let Some(sha) = event.head_sha.as_deref() else {
            continue;
        };
        for scope in event_scopes(event) {
            let replace = latest_by_scope
                .get(&scope)
                .is_none_or(|(_, push_seq)| event.seq >= *push_seq);
            if replace {
                latest_by_scope.insert(scope, (sha.to_owned(), event.seq));
            }
        }
    }

    let mut superseded = Vec::new();
    for event in events {
        let Some(sha) = event.head_sha.as_deref() else {
            continue;
        };
        for scope in event_scopes(event) {
            if let Some((latest_sha, push_seq)) = latest_by_scope.get(&scope)
                && latest_sha != sha
                && event.seq < *push_seq
                && !superseded.iter().any(|existing: &String| existing == sha)
            {
                superseded.push(sha.to_owned());
                break;
            }
        }
    }
    superseded
}

#[must_use]
pub fn build_digest_batch(
    repo: &str,
    cursor: Option<String>,
    _window_start: &str,
    _window_end: &str,
    events: Vec<WfgEvent>,
    urgent: bool,
    suppressed_count: u64,
) -> DigestBatch {
    let min_seq = events.iter().map(|e| e.seq).min().unwrap_or(0);
    let max_seq = events.iter().map(|e| e.seq).max().unwrap_or(0);
    let prev_seq = cursor.as_deref().and_then(|c| parse_cursor(c).ok());
    let latest_head_sha = events.iter().rev().find_map(|e| e.head_sha.clone());
    let superseded_shas = collect_superseded_shas(&events, latest_head_sha.as_deref());
    let checks_summary = summarize_checks(&events);
    let comment_summaries = summarize_comments(&events);
    let window_start_cursor = cursor.unwrap_or_else(|| format_cursor(min_seq));
    let end_seq = prev_seq.map_or(max_seq, |p| max_seq.max(p));
    let window_end_cursor = format_cursor(end_seq);
    DigestBatch {
        repo: repo.to_owned(),
        window_start_cursor,
        window_end_cursor,
        latest_head_sha,
        superseded_shas,
        urgent,
        urgent_triggers: Vec::new(),
        morning_digest: false,
        dropped_count: suppressed_count,
        checks_summary,
        comment_summaries,
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(seq: u64, event: &str, action: Option<&str>) -> WfgEvent {
        WfgEvent {
            seq,
            delivery_id: format!("d-{seq}"),
            repo: "owner/repo".to_owned(),
            event: event.to_owned(),
            action: action.map(str::to_owned),
            received_at: "2026-12-26T00:00:00Z".to_owned(),
            pr_numbers: vec![42],
            head_sha: Some("aaa111".to_owned()),
            run_id: Some(10),
            run_attempt: Some(1),
            actor: Some("reviewer".to_owned()),
            actor_is_bot: false,
            state: None,
            conclusion: Some("success".to_owned()),
            context: Some("CI / test".to_owned()),
            label: None,
            marker: None,
            url: None,
        }
    }

    #[test]
    fn evaluates_pr_ci_with_ignore_glob_and_superseded_head() {
        let mut spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            head: Some("oldsha".to_owned()),
            ignore: vec!["Gate: *".to_owned()],
            ..WaitSpec::default()
        };

        let mut ignored = sample_event(1, "check_run", Some("completed"));
        ignored.context = Some("Gate: Preview".to_owned());
        assert!(evaluate_wait_event(&spec, &ignored).is_none());

        let mut sync = sample_event(2, "pull_request", Some("synchronize"));
        sync.head_sha = Some("newsha".to_owned());
        let sup = evaluate_wait_event(&spec, &sync).expect("superseded");
        assert_eq!(sup.verdict, Verdict::Superseded);
        assert_eq!(sup.exit_code, 5);

        spec.follow_head = true;
        assert!(evaluate_wait_event(&spec, &sync).is_none());
    }

    #[test]
    fn evaluates_watch_filters_and_urgent_patterns() {
        let spec = WatchSpec {
            repo: "owner/repo".to_owned(),
            prs: vec![42],
            since: Some("seq_5".to_owned()),
            ignore_bots: true,
            urgent_on: vec!["pull_request.closed".to_owned()],
            ..WatchSpec::default()
        };
        let old = sample_event(5, "pull_request", Some("closed"));
        assert!(!event_matches_watch(&spec, &old));

        let mut bot = sample_event(6, "issue_comment", Some("created"));
        bot.actor_is_bot = true;
        assert!(!event_matches_watch(&spec, &bot));

        let human = sample_event(7, "pull_request", Some("closed"));
        assert!(event_matches_watch(&spec, &human));
        assert!(is_urgent_event(&spec, &human));
    }

    #[test]
    fn scopes_head_supersede_to_pr_and_ignores_stale_sha_checks() {
        let spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            head: Some("pinned".to_owned()),
            ..WaitSpec::default()
        };

        let mut other_pr_sync = sample_event(1, "pull_request", Some("synchronize"));
        other_pr_sync.pr_numbers = vec![99];
        other_pr_sync.head_sha = Some("other".to_owned());
        assert!(evaluate_wait_event(&spec, &other_pr_sync).is_none());

        let mut stale_check = sample_event(2, "check_run", Some("completed"));
        stale_check.head_sha = Some("old".to_owned());
        assert!(evaluate_wait_event(&spec, &stale_check).is_none());
    }

    #[test]
    fn honors_label_added_only_and_issue_number_and_closed_exit_zero() {
        let pr_spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Label),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            added: vec!["ready".to_owned()],
            ..WaitSpec::default()
        };
        let mut unlabeled = sample_event(1, "pull_request", Some("unlabeled"));
        unlabeled.label = Some("anything".to_owned());
        assert!(evaluate_wait_event(&pr_spec, &unlabeled).is_none());

        let mut labeled = sample_event(2, "pull_request", Some("labeled"));
        labeled.label = Some("ready".to_owned());
        assert_eq!(
            evaluate_wait_event(&pr_spec, &labeled)
                .expect("match")
                .verdict,
            Verdict::LabelMatched
        );

        let issue_spec = WaitSpec {
            target: WaitTarget::Issue(IssueEventMode::Closed),
            repo: "owner/repo".to_owned(),
            issue_number: Some(77),
            ..WaitSpec::default()
        };
        let mut empty_num = sample_event(3, "issues", Some("closed"));
        empty_num.pr_numbers = Vec::new();
        assert!(evaluate_wait_event(&issue_spec, &empty_num).is_none());

        let mut matched = sample_event(4, "issues", Some("closed"));
        matched.pr_numbers = vec![77];
        let v = evaluate_wait_event(&issue_spec, &matched).expect("issue closed");
        assert_eq!(v.verdict, Verdict::EventMatched);
        assert_eq!(v.exit_code, 0);
    }

    #[test]
    fn respects_until_complete_without_fail_fast_and_await_check() {
        let spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Ci),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            until: CiUntil::Complete,
            fail_fast: false,
            await_check: vec!["build/*".to_owned()],
            ..WaitSpec::default()
        };
        let mut failing = sample_event(1, "check_run", Some("completed"));
        failing.conclusion = Some("failure".to_owned());
        assert!(evaluate_wait_event(&spec, &failing).is_none());

        let mut unrelated_ok = sample_event(2, "check_run", Some("completed"));
        unrelated_ok.context = Some("lint".to_owned());
        assert!(evaluate_wait_event(&spec, &unrelated_ok).is_none());

        let mut awaited_ok = sample_event(3, "check_run", Some("completed"));
        awaited_ok.context = Some("build/linux".to_owned());
        // Single check_run must NOT emit Complete; await authoritative wfg_verdict.
        assert!(evaluate_wait_event(&spec, &awaited_ok).is_none());

        let mut complete_verdict = sample_event(4, "wfg_verdict", None);
        complete_verdict.state = Some("COMPLETE".to_owned());
        complete_verdict.context = Some("unit-tests, lint".to_owned());
        let v = evaluate_wait_event(&spec, &complete_verdict).expect("wfg COMPLETE");
        assert_eq!(v.verdict, Verdict::Complete);
        assert_eq!(v.failing_checks, vec!["unit-tests", "lint"]);

        let mut ff_spec = spec.clone();
        ff_spec.fail_fast = true;
        assert_eq!(
            evaluate_wait_event(&ff_spec, &failing)
                .expect("fail fast")
                .verdict,
            Verdict::CiFailed
        );
    }

    #[test]
    fn normalizes_html_comment_markers_exact_and_ignores_self_actor() {
        let comment_spec = WaitSpec {
            target: WaitTarget::Pr(PrMode::Comment),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            marker: Some("<!-- deploy-preview -->".to_owned()),
            ..WaitSpec::default()
        };
        let mut evt = sample_event(1, "issue_comment", Some("created"));
        evt.marker = Some("deploy-preview".to_owned());
        assert_eq!(
            evaluate_wait_event(&comment_spec, &evt)
                .expect("marker match")
                .verdict,
            Verdict::Commented
        );

        let mut partial = sample_event(1, "issue_comment", Some("created"));
        partial.marker = Some("deploy-preview-extra".to_owned());
        assert!(evaluate_wait_event(&comment_spec, &partial).is_none());

        let watch_spec = WatchSpec {
            repo: "owner/repo".to_owned(),
            ignore_self: true,
            ignore_self_login: Some("octocat".to_owned()),
            ..WatchSpec::default()
        };
        let mut self_evt = sample_event(2, "issue_comment", Some("created"));
        self_evt.actor = Some("Octocat".to_owned());
        assert!(is_event_suppressed(&watch_spec, &self_evt));
        assert!(!event_matches_watch(&watch_spec, &self_evt));

        let mut other_evt = sample_event(3, "issue_comment", Some("created"));
        other_evt.actor = Some("teammate".to_owned());
        assert!(event_matches_watch(&watch_spec, &other_evt));
    }

    #[test]
    fn urgent_triggers_deploy_release_and_run_attempt_match_gateway_semantics() {
        let watch = WatchSpec {
            repo: "owner/repo".to_owned(),
            urgent_on: vec![
                "pr.conflicting".to_owned(),
                "queue.ejected".to_owned(),
                "deploy.approval_needed".to_owned(),
                "pull_request:closed".to_owned(),
            ],
            ..WatchSpec::default()
        };
        let mut conflict = sample_event(1, "pull_request", Some("opened"));
        conflict.state = Some("CONFLICTING".to_owned());
        assert_eq!(
            matching_urgent_triggers(&watch, &conflict),
            vec!["pr.conflicting"]
        );

        let mut ejected = sample_event(2, "merge_group", Some("destroyed"));
        ejected.state = Some("ejected".to_owned());
        assert_eq!(
            matching_urgent_triggers(&watch, &ejected),
            vec!["queue.ejected"]
        );

        let mut approval = sample_event(3, "deployment_protection_rule", Some("requested"));
        assert_eq!(
            matching_urgent_triggers(&watch, &approval),
            vec!["deploy.approval_needed"]
        );

        let closed = sample_event(4, "pull_request", Some("closed"));
        assert_eq!(
            matching_urgent_triggers(&watch, &closed),
            vec!["pull_request:closed"]
        );

        // Deploy semantics: waiting/protection_rule -> PendingDeployment, pending -> None.
        let deploy_spec = WaitSpec {
            target: WaitTarget::Deploy,
            repo: "owner/repo".to_owned(),
            environment: Some("prod".to_owned()),
            ..WaitSpec::default()
        };
        let mut pending = sample_event(5, "deployment_status", None);
        pending.context = Some("prod".to_owned());
        pending.state = Some("pending".to_owned());
        assert!(evaluate_wait_event(&deploy_spec, &pending).is_none());

        let mut waiting = sample_event(6, "deployment_status", None);
        waiting.context = Some("prod".to_owned());
        waiting.state = Some("waiting".to_owned());
        assert_eq!(
            evaluate_wait_event(&deploy_spec, &waiting)
                .expect("waiting")
                .verdict,
            Verdict::PendingDeployment
        );
        approval.context = Some("prod".to_owned());
        assert_eq!(
            evaluate_wait_event(&deploy_spec, &approval)
                .expect("protection rule")
                .verdict,
            Verdict::PendingDeployment
        );

        // Release semantics: glob match + Complete verdict.
        let release_spec = WaitSpec {
            target: WaitTarget::Release,
            repo: "owner/repo".to_owned(),
            tag: Some("v1.*".to_owned()),
            ..WaitSpec::default()
        };
        let mut rel = sample_event(7, "release", Some("published"));
        rel.marker = Some("v1.2.3".to_owned());
        assert_eq!(
            evaluate_wait_event(&release_spec, &rel)
                .expect("release match")
                .verdict,
            Verdict::Complete
        );

        // Run semantics: Complete on success, Superseded when run_attempt > spec.attempt.
        let run_spec = WaitSpec {
            target: WaitTarget::Run,
            repo: "owner/repo".to_owned(),
            run_id: Some(10),
            attempt: Some(1),
            ..WaitSpec::default()
        };
        let mut rerun = sample_event(8, "workflow_run", Some("completed"));
        rerun.run_attempt = Some(2);
        assert_eq!(
            evaluate_wait_event(&run_spec, &rerun)
                .expect("superseded attempt")
                .verdict,
            Verdict::Superseded
        );
        let ok_run = sample_event(9, "workflow_run", Some("completed"));
        assert_eq!(
            evaluate_wait_event(&run_spec, &ok_run)
                .expect("complete run")
                .verdict,
            Verdict::Complete
        );
    }

    #[test]
    fn build_digest_batch_populates_summaries_superseded_shas_and_triggers() {
        let mut c1 = sample_event(1, "check_run", Some("in_progress"));
        c1.head_sha = Some("sha_old".to_owned());
        c1.conclusion = None;
        c1.state = Some("in_progress".to_owned());
        c1.context = Some("CI / test".to_owned());

        let mut push_new = sample_event(2, "pull_request", Some("synchronize"));
        push_new.head_sha = Some("sha_new".to_owned());

        let mut other_pr_check = sample_event(3, "check_run", Some("completed"));
        other_pr_check.pr_numbers = vec![99];
        other_pr_check.head_sha = Some("sha_other_pr".to_owned());
        other_pr_check.conclusion = Some("stale".to_owned());
        other_pr_check.context = Some("CI / other".to_owned());

        let mut c2 = sample_event(4, "check_run", Some("completed"));
        c2.head_sha = Some("sha_new".to_owned());
        c2.conclusion = Some("success".to_owned());
        c2.state = Some("completed".to_owned());
        c2.context = Some("CI / test".to_owned());

        let mut c3 = sample_event(5, "check_run", Some("completed"));
        c3.head_sha = Some("sha_new".to_owned());
        c3.conclusion = Some("startup_failure".to_owned());
        c3.state = Some("completed".to_owned());
        c3.context = Some("CI / lint".to_owned());

        let mut cm1 = sample_event(6, "issue_comment", Some("created"));
        cm1.head_sha = Some("sha_new".to_owned());
        cm1.marker = Some("bot-report".to_owned());
        cm1.url = Some("https://github.com/owner/repo/pull/42#issuecomment-1".to_owned());

        let mut cm2 = sample_event(7, "issue_comment", Some("edited"));
        cm2.head_sha = Some("sha_new".to_owned());
        cm2.marker = Some("bot-report".to_owned());
        cm2.url = Some("https://github.com/owner/repo/pull/42#issuecomment-1".to_owned());

        // Two unmarked comments without URLs by same actor must NOT collapse.
        let mut unmarked1 = sample_event(8, "issue_comment", Some("created"));
        unmarked1.head_sha = Some("sha_new".to_owned());
        unmarked1.url = None;
        unmarked1.marker = None;
        let mut unmarked2 = sample_event(9, "issue_comment", Some("created"));
        unmarked2.head_sha = Some("sha_new".to_owned());
        unmarked2.url = None;
        unmarked2.marker = None;

        let batch = build_digest_batch(
            "owner/repo",
            Some("seq_0".to_owned()),
            "2026-12-26T00:00:00Z",
            "2026-12-26T00:00:03Z",
            vec![
                c1,
                push_new,
                other_pr_check,
                c2,
                c3,
                cm1,
                cm2,
                unmarked1,
                unmarked2,
            ],
            true,
            2,
        );
        assert_eq!(batch.window_start_cursor, "seq_0");
        assert_eq!(batch.window_end_cursor, "seq_9");
        assert_eq!(batch.latest_head_sha.as_deref(), Some("sha_new"));
        // Only sha_old on PR 42 is superseded; sha_other_pr on PR 99 is NOT.
        assert_eq!(batch.superseded_shas, vec!["sha_old"]);
        assert_eq!(batch.dropped_count, 2);
        assert_eq!(batch.checks_summary.passed_count, 1);
        assert_eq!(batch.checks_summary.neutral_count, 1);
        assert_eq!(batch.checks_summary.failed_checks, vec!["CI / lint"]);
        assert_eq!(batch.comment_summaries.len(), 3);
        let marked = batch
            .comment_summaries
            .iter()
            .find(|c| c.marker.as_deref() == Some("bot-report"))
            .expect("marked comment");
        assert_eq!(marked.edit_count, 1);
        assert_eq!(marked.transitions, 2);
    }

    #[test]
    fn pr_review_honors_marker_filter_with_or_without_html_comment_wrappers() {
        let spec_bare = WaitSpec {
            target: WaitTarget::Pr(PrMode::Review),
            repo: "owner/repo".to_owned(),
            pr_numbers: vec![42],
            marker: Some("review-tag".to_owned()),
            ..WaitSpec::default()
        };
        let spec_wrapped = WaitSpec {
            marker: Some("<!-- review-tag -->".to_owned()),
            ..spec_bare.clone()
        };

        let mut no_marker = sample_event(1, "pull_request_review", Some("submitted"));
        no_marker.state = Some("approved".to_owned());
        no_marker.marker = None;
        assert!(evaluate_wait_event(&spec_bare, &no_marker).is_none());
        assert!(evaluate_wait_event(&spec_wrapped, &no_marker).is_none());

        let mut wrong_marker = no_marker.clone();
        wrong_marker.marker = Some("other-tag".to_owned());
        assert!(evaluate_wait_event(&spec_bare, &wrong_marker).is_none());

        let mut bare_match = no_marker.clone();
        bare_match.marker = Some("review-tag".to_owned());
        assert_eq!(
            evaluate_wait_event(&spec_bare, &bare_match)
                .expect("bare match")
                .verdict,
            Verdict::Reviewed
        );
        assert_eq!(
            evaluate_wait_event(&spec_wrapped, &bare_match)
                .expect("wrapped spec matches bare event")
                .verdict,
            Verdict::Reviewed
        );

        let mut wrapped_match = no_marker;
        wrapped_match.marker = Some("<!-- review-tag -->".to_owned());
        assert_eq!(
            evaluate_wait_event(&spec_bare, &wrapped_match)
                .expect("bare spec matches wrapped event")
                .verdict,
            Verdict::Reviewed
        );
    }
}
