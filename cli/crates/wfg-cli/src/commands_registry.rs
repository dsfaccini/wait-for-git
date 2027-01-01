use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wfg_mux::{
    MuxError, read_regular_file_0600_bounded, read_regular_file_nofollow, verify_secure_dir,
    verify_user_owned_dir, write_file_atomic_in_user_dir, write_file_atomic_mode,
};
use wfg_proto::ActionReceiptKind;
use wfg_proto::expr::{
    CompositeExpr, analyze_expr, format_expr, parse_expr, validate_composite_expr,
};

use crate::config::{HostPaths, check_path_chain_not_symlink};

pub const MAX_COMMANDS_FILE_BYTES: usize = 256 * 1024;
pub const MAX_COMMAND_PARAMS: usize = 8;
pub const MAX_EXPANSION_DEPTH: usize = 8;
pub const MAX_PLAN_STAGES: usize = 16;

const RESERVED_NAMES: &[&str] = &[
    // Built-in CLI subcommands
    "pr",
    "expr",
    "chain",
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
    "register",
    "unregister",
    "commands",
    "describe",
    "expand",
    "validate",
    "trust",
    // Built-in PrMode & single-word expression predicates/operators
    "ready",
    "ci",
    "review",
    "comment",
    "label",
    "queue",
    "closed",
    "quiet",
    "draft",
    "mergeable",
    "merged",
    "threads",
    "and",
    "or",
    "not",
    "then",
    "for",
    "within",
    "otherwise",
    "enqueue",
    "wake",
];

const OPERATOR_KEYWORDS: &[&str] = &["and", "or", "not", "then", "for", "within", "otherwise"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandScope {
    Personal,
    Repo,
    Local,
}

impl CommandScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Repo => "repo",
            Self::Local => "local",
        }
    }

    #[must_use]
    pub const fn file_mode(self) -> u32 {
        match self {
            Self::Personal | Self::Local => 0o600,
            Self::Repo => 0o644,
        }
    }
}

impl fmt::Display for CommandScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandsFileYaml {
    #[serde(default)]
    pub commands: BTreeMap<String, CommandEntryYaml>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CommandEntryYaml {
    Expr(String),
    Full(CommandFullYaml),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandFullYaml {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub run: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredCommand {
    pub name: String,
    pub scope: CommandScope,
    pub source_path: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub run: String,
}

#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    /// Effective commands after precedence resolution (`local > repo > personal`).
    pub commands: BTreeMap<String, RegisteredCommand>,
    /// All definitions loaded across scopes (including shadowed definitions) for validation.
    pub all_entries: Vec<RegisteredCommand>,
    pub repo_root: Option<PathBuf>,
    pub repo_yaml_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocalAction {
    LabelAdd { label: String },
    RequestReview { reviewer: String },
    Enqueue,
    Wake,
}

impl LocalAction {
    #[must_use]
    pub const fn is_mutation(&self) -> bool {
        !matches!(self, Self::Wake)
    }

    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::LabelAdd { .. } => "label_add",
            Self::RequestReview { .. } => "request_review",
            Self::Enqueue => "enqueue",
            Self::Wake => "wake",
        }
    }

    #[must_use]
    pub const fn receipt_kind(&self) -> ActionReceiptKind {
        match self {
            Self::LabelAdd { .. } => ActionReceiptKind::LabelAdd,
            Self::RequestReview { .. } => ActionReceiptKind::RequestReview,
            Self::Enqueue => ActionReceiptKind::Enqueue,
            Self::Wake => ActionReceiptKind::Wake,
        }
    }

    #[must_use]
    pub fn arg_str(&self) -> Option<&str> {
        match self {
            Self::LabelAdd { label } => Some(label.as_str()),
            Self::RequestReview { reviewer } => Some(reviewer.as_str()),
            Self::Enqueue | Self::Wake => None,
        }
    }

    #[must_use]
    pub const fn required_permission(&self) -> Option<&'static str> {
        match self {
            Self::LabelAdd { .. } => Some("issues:write"),
            Self::RequestReview { .. } | Self::Enqueue => Some("pull_requests:write"),
            Self::Wake => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stageType", rename_all = "snake_case")]
pub enum PlanStage {
    #[serde(rename_all = "camelCase")]
    Wait {
        stage_index: usize,
        canonical: String,
        pr_numbers: Vec<u64>,
        expr: CompositeExpr,
    },
    #[serde(rename_all = "camelCase")]
    Action {
        stage_index: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
        action: LocalAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpandedPlan {
    pub stages: Vec<PlanStage>,
    pub has_mutations: bool,
    pub uses_repo_scope: bool,
    pub referenced_commands: Vec<(String, CommandScope)>,
    pub referenced_prs: Vec<u64>,
    pub plan_digest: String,
}

impl ExpandedPlan {
    /// If every stage is a pure `Wait` stage, collapse into a single `CompositeExpr`
    /// so the CLI can execute it in one server-side subscription.
    #[must_use]
    pub fn as_single_wait_expr(&self) -> Option<CompositeExpr> {
        if self.has_mutations || self.stages.is_empty() {
            return None;
        }
        let mut wait_exprs = Vec::with_capacity(self.stages.len());
        for stage in &self.stages {
            match stage {
                PlanStage::Wait { expr, .. } => wait_exprs.push(expr.clone()),
                PlanStage::Action { .. } => return None,
            }
        }
        if wait_exprs.len() == 1 {
            return wait_exprs.pop();
        }
        let mut seq = CompositeExpr::Sequence { stages: wait_exprs };
        let mut used = BTreeSet::new();
        let mut hold_counter = 0usize;
        let mut deadline_counter = 0usize;
        reassign_composite_ids(
            &mut seq,
            &mut used,
            &mut hold_counter,
            &mut deadline_counter,
        );
        if validate_composite_expr(&seq).is_ok() {
            Some(seq)
        } else {
            None
        }
    }

    pub fn leading_wait_prefix(&self) -> Option<(Vec<u64>, CompositeExpr)> {
        let mut wait_exprs = Vec::new();
        let mut pr_numbers = BTreeSet::new();
        for stage in &self.stages {
            match stage {
                PlanStage::Wait {
                    pr_numbers: stage_prs,
                    expr,
                    ..
                } => {
                    wait_exprs.push(expr.clone());
                    for pr in stage_prs {
                        pr_numbers.insert(*pr);
                    }
                }
                PlanStage::Action { .. } => break,
            }
        }
        if wait_exprs.is_empty() {
            return None;
        }
        let prs: Vec<u64> = pr_numbers.into_iter().collect();
        if wait_exprs.len() == 1 {
            return wait_exprs.pop().map(|expr| (prs, expr));
        }
        let mut seq = CompositeExpr::Sequence { stages: wait_exprs };
        let mut used = BTreeSet::new();
        let mut hold_counter = 0usize;
        let mut deadline_counter = 0usize;
        reassign_composite_ids(
            &mut seq,
            &mut used,
            &mut hold_counter,
            &mut deadline_counter,
        );
        if validate_composite_expr(&seq).is_ok() {
            Some((prs, seq))
        } else {
            None
        }
    }

    #[must_use]
    pub fn required_permissions(&self) -> Vec<&'static str> {
        let mut perms: BTreeSet<&'static str> = BTreeSet::new();
        for stage in &self.stages {
            if let PlanStage::Action { action, .. } = stage
                && let Some(perm) = action.required_permission()
            {
                perms.insert(perm);
            }
        }
        perms.into_iter().collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprToken {
    LParen,
    RParen,
    Comma,
    Word(String),
    Str(String),
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn scope_file_path(
    paths: &HostPaths,
    repo_root: Option<&Path>,
    scope: CommandScope,
) -> Result<(PathBuf, PathBuf), String> {
    match scope {
        CommandScope::Personal => Ok((paths.xdg_config_dir.clone(), paths.commands_path.clone())),
        CommandScope::Repo => {
            let root = repo_root
                .ok_or_else(|| "repo scope requires being inside a git repository".to_owned())?;
            Ok((root.to_path_buf(), root.join(".wfg.yaml")))
        }
        CommandScope::Local => {
            let root = repo_root
                .ok_or_else(|| "local scope requires being inside a git repository".to_owned())?;
            Ok((root.to_path_buf(), root.join(".wfg.local.yaml")))
        }
    }
}

pub fn validate_command_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "invalid command name '{name}': must be 1..=64 characters"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().expect("non-empty");
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "invalid command name '{name}': must start with a lowercase ASCII letter"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(format!(
            "invalid command name '{name}': allowed characters are a-z, 0-9, '_', '-'"
        ));
    }
    if RESERVED_NAMES.contains(&name) {
        return Err(format!(
            "command name '{name}' is reserved by a built-in command or expression keyword"
        ));
    }
    Ok(())
}

pub fn validate_param_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err(format!(
            "invalid parameter name '{name}': must be 1..=32 characters"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().expect("non-empty");
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "invalid parameter name '{name}': must start with a lowercase ASCII letter"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(format!(
            "invalid parameter name '{name}': allowed characters are a-z, 0-9, '_', '-'"
        ));
    }
    Ok(())
}

pub fn validate_params_list(params: &[String]) -> Result<(), String> {
    if params.len() > MAX_COMMAND_PARAMS {
        return Err(format!(
            "command defines {} params (maximum is {MAX_COMMAND_PARAMS})",
            params.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for p in params {
        validate_param_name(p)?;
        if !seen.insert(p.as_str()) {
            return Err(format!("duplicate parameter name '{p}'"));
        }
    }
    Ok(())
}

pub fn validate_param_value(val: &str) -> Result<(), String> {
    if val.is_empty() || val.len() > 128 {
        return Err("parameter value must be 1..=128 characters".to_owned());
    }
    for ch in val.chars() {
        if ch.is_whitespace()
            || ch.is_ascii_control()
            || ch == '\0'
            || matches!(
                ch,
                '"' | '\'' | '`' | '(' | ')' | ',' | '\\' | '$' | ';' | '|' | '&' | '<' | '>'
            )
        {
            return Err(format!(
                "parameter value '{val}' contains forbidden character {ch:?}"
            ));
        }
    }
    let lower = val.to_ascii_lowercase();
    if OPERATOR_KEYWORDS.contains(&lower.as_str()) {
        return Err(format!(
            "parameter value '{val}' cannot be a bare expression operator keyword"
        ));
    }
    Ok(())
}

pub fn validate_label_arg(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > 128 {
        return Err("label name must be 1..=128 characters".to_owned());
    }
    if label.chars().any(|c| c.is_ascii_control() || c == '\0') {
        return Err("label name must not contain control characters or newlines".to_owned());
    }
    Ok(())
}

pub fn validate_reviewer_arg(reviewer: &str) -> Result<(), String> {
    if reviewer.is_empty() || reviewer.len() > 128 {
        return Err("reviewer must be 1..=128 characters".to_owned());
    }
    if reviewer.starts_with('-') {
        return Err(format!("reviewer '{reviewer}' must not start with '-'"));
    }
    let base = reviewer.strip_suffix("[bot]").unwrap_or(reviewer);
    if base.is_empty() {
        return Err(format!("invalid reviewer '{reviewer}'"));
    }
    let slash_count = base.chars().filter(|&c| c == '/').count();
    if slash_count > 1 {
        return Err(format!(
            "invalid reviewer '{reviewer}': at most one '/' allowed for org/team slugs"
        ));
    }
    if let Some((org, team)) = base.split_once('/') {
        if reviewer.ends_with("[bot]") || org.is_empty() || team.is_empty() {
            return Err(format!("invalid team reviewer slug '{reviewer}'"));
        }
        if !is_login_segment(org) || !is_login_segment(team) {
            return Err(format!("invalid team reviewer slug '{reviewer}'"));
        }
    } else if !is_login_segment(base) {
        return Err(format!("invalid reviewer login '{reviewer}'"));
    }
    Ok(())
}

fn is_login_segment(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

pub fn lex_tokens(input: &str) -> Result<Vec<ExprToken>, String> {
    let mut tokens = Vec::new();
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0;

    while i < chars.len() {
        let (offset, ch) = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(ExprToken::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(ExprToken::RParen);
                i += 1;
            }
            ',' => {
                tokens.push(ExprToken::Comma);
                i += 1;
            }
            '"' | '\'' => {
                let quote = ch;
                let mut val = String::new();
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    let (_, c) = chars[i];
                    if c == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(format!(
                                "unterminated escape sequence (at column {})",
                                offset + 1
                            ));
                        }
                        let (_, escaped) = chars[i];
                        match escaped {
                            '\\' | '"' | '\'' => val.push(escaped),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                        i += 1;
                        continue;
                    }
                    if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    }
                    val.push(c);
                    i += 1;
                }
                if !closed {
                    return Err(format!(
                        "unterminated quoted string (at column {})",
                        offset + 1
                    ));
                }
                if val.is_empty() {
                    return Err(format!("empty quoted string (at column {})", offset + 1));
                }
                tokens.push(ExprToken::Str(val));
            }
            _ => {
                let start = offset;
                let mut end = offset + ch.len_utf8();
                i += 1;
                while i < chars.len() {
                    let (next_off, next_ch) = chars[i];
                    if next_ch.is_whitespace() || matches!(next_ch, '(' | ')' | ',' | '"' | '\'') {
                        break;
                    }
                    end = next_off + next_ch.len_utf8();
                    i += 1;
                }
                tokens.push(ExprToken::Word(input[start..end].to_owned()));
            }
        }
    }
    Ok(tokens)
}

fn quote_expr_str(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn serialize_tokens(tokens: &[ExprToken]) -> String {
    let mut out = String::new();
    for (idx, tok) in tokens.iter().enumerate() {
        let needs_space = if idx == 0 {
            false
        } else {
            !matches!(
                (&tokens[idx - 1], tok),
                (ExprToken::LParen, _) | (_, ExprToken::RParen) | (_, ExprToken::Comma)
            )
        };
        if needs_space {
            out.push(' ');
        }
        match tok {
            ExprToken::LParen => out.push('('),
            ExprToken::RParen => out.push(')'),
            ExprToken::Comma => out.push(','),
            ExprToken::Word(w) => out.push_str(w),
            ExprToken::Str(s) => out.push_str(&quote_expr_str(s)),
        }
    }
    out
}

pub fn validate_declared_params_in_body(run: &str, params: &[String]) -> Result<(), String> {
    let tokens = lex_tokens(run)?;
    if tokens.is_empty() {
        return Err("command body must not be empty".to_owned());
    }
    let declared: BTreeSet<&str> = params.iter().map(String::as_str).collect();
    for tok in &tokens {
        if let ExprToken::Word(w) = tok
            && let Some(param_name) = w.strip_prefix('$')
        {
            if param_name.is_empty() {
                return Err("bare '$' token is not allowed in command body".to_owned());
            }
            if !declared.contains(param_name) {
                return Err(format!(
                    "undeclared parameter '${param_name}' in command body"
                ));
            }
        }
    }
    Ok(())
}

/// Perform AST-token-level parameter substitution, replacing `Word("$param")` with
/// an atomic `Str(value)` token without re-lexing or shell-string interpolation.
pub fn substitute_params_in_tokens(
    tokens: &[ExprToken],
    params: &[String],
    args: &[String],
) -> Result<Vec<ExprToken>, String> {
    if params.len() != args.len() {
        return Err(format!(
            "expected {} argument(s) ({}), got {}",
            params.len(),
            params.join(", "),
            args.len()
        ));
    }
    let mut bindings: BTreeMap<&str, &str> = BTreeMap::new();
    for (p, v) in params.iter().zip(args.iter()) {
        validate_param_value(v)?;
        bindings.insert(p.as_str(), v.as_str());
    }
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        match tok {
            ExprToken::Word(w) => {
                if let Some(name) = w.strip_prefix('$') {
                    let Some(val) = bindings.get(name) else {
                        return Err(format!("undeclared parameter '${name}' in command body"));
                    };
                    out.push(ExprToken::Str((*val).to_owned()));
                } else {
                    out.push(tok.clone());
                }
            }
            other => out.push(other.clone()),
        }
    }
    Ok(out)
}

fn next_unique_id(used: &mut BTreeSet<String>, base: String) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn reassign_composite_ids(
    node: &mut CompositeExpr,
    used: &mut BTreeSet<String>,
    hold_counter: &mut usize,
    deadline_counter: &mut usize,
) {
    match node {
        CompositeExpr::Leaf {
            id,
            pr_number,
            spec,
            ..
        } => {
            *id = next_unique_id(used, format!("pr{pr_number}_{}", spec.predicate_name()));
        }
        CompositeExpr::AllOf { children }
        | CompositeExpr::Either { children }
        | CompositeExpr::Sequence { stages: children } => {
            for child in children {
                reassign_composite_ids(child, used, hold_counter, deadline_counter);
            }
        }
        CompositeExpr::Negate { child } => {
            reassign_composite_ids(child, used, hold_counter, deadline_counter);
        }
        CompositeExpr::HoldFor { id, child, .. } => {
            loop {
                *hold_counter += 1;
                let candidate = format!("hold_{}", *hold_counter);
                if used.insert(candidate.clone()) {
                    *id = candidate;
                    break;
                }
            }
            reassign_composite_ids(child, used, hold_counter, deadline_counter);
        }
        CompositeExpr::Deadline { id, child, .. } => {
            loop {
                *deadline_counter += 1;
                let candidate = format!("deadline_{}", *deadline_counter);
                if used.insert(candidate.clone()) {
                    *id = candidate;
                    break;
                }
            }
            reassign_composite_ids(child, used, hold_counter, deadline_counter);
        }
    }
}

fn ensure_local_yaml_not_git_tracked(repo_root: &Path) -> Result<(), String> {
    let output = match StdCommand::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-files", "--error-unmatch", "--", ".wfg.local.yaml"])
        .output()
    {
        Ok(out) => out,
        Err(_) => return Ok(()),
    };
    if output.status.success() {
        return Err(
            "refusing git-tracked .wfg.local.yaml; put shared repo commands in .wfg.yaml and trust with 'wfg trust'"
                .to_owned(),
        );
    }
    Ok(())
}

fn read_scope_bytes(root: &Path, path: &Path, scope: CommandScope) -> Result<Vec<u8>, String> {
    match scope {
        CommandScope::Personal => {
            let parent = path.parent().unwrap_or(root);
            verify_secure_dir(parent).map_err(|e| format!("{}: {e}", path.display()))?;
            read_regular_file_0600_bounded(path, MAX_COMMANDS_FILE_BYTES)
                .map_err(|e| format!("{}: {e}", path.display()))
        }
        CommandScope::Local => {
            ensure_local_yaml_not_git_tracked(root)?;
            verify_user_owned_dir(root).map_err(|e| format!("{}: {e}", path.display()))?;
            read_regular_file_0600_bounded(path, MAX_COMMANDS_FILE_BYTES)
                .map_err(|e| format!("{}: {e}", path.display()))
        }
        CommandScope::Repo => read_regular_file_nofollow(path, MAX_COMMANDS_FILE_BYTES, false)
            .map_err(|e| format!("{}: {e}", path.display())),
    }
}

fn load_scope_file(
    root: &Path,
    path: &Path,
    scope: CommandScope,
) -> Result<Option<(CommandsFileYaml, String)>, String> {
    if scope == CommandScope::Local {
        ensure_local_yaml_not_git_tracked(root)?;
    }
    let exists =
        check_path_chain_not_symlink(root, path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !exists {
        return Ok(None);
    }
    let raw = read_scope_bytes(root, path, scope)?;
    let digest = sha256_hex(&raw);
    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("{}: file must be valid UTF-8: {e}", path.display()))?;
    let parsed: CommandsFileYaml = if text.trim().is_empty() {
        CommandsFileYaml {
            commands: BTreeMap::new(),
        }
    } else {
        serde_yaml_ng::from_str(text)
            .map_err(|e| format!("{}: invalid YAML: {e}", path.display()))?
    };
    Ok(Some((parsed, digest)))
}

fn entry_to_registered(
    name: String,
    entry: CommandEntryYaml,
    scope: CommandScope,
    source_path: &Path,
) -> Result<RegisteredCommand, String> {
    validate_command_name(&name)?;
    let (params, description, run) = match entry {
        CommandEntryYaml::Expr(run) => (Vec::new(), None, run),
        CommandEntryYaml::Full(full) => (full.params, full.description, full.run),
    };
    let trimmed_run = run.trim().to_owned();
    if trimmed_run.is_empty() {
        return Err(format!(
            "command '{name}' in {} has empty body",
            source_path.display()
        ));
    }
    validate_params_list(&params)?;
    validate_declared_params_in_body(&trimmed_run, &params)
        .map_err(|e| format!("command '{name}' in {}: {e}", source_path.display()))?;
    Ok(RegisteredCommand {
        name,
        scope,
        source_path: source_path.to_path_buf(),
        params,
        description,
        run: trimmed_run,
    })
}

pub fn load_registry(
    paths: &HostPaths,
    repo_root: Option<&Path>,
) -> Result<CommandRegistry, String> {
    let mut registry = CommandRegistry {
        repo_root: repo_root.map(Path::to_path_buf),
        ..CommandRegistry::default()
    };

    let mut load_order = vec![(
        CommandScope::Personal,
        paths.xdg_config_dir.clone(),
        paths.commands_path.clone(),
    )];
    if let Some(root) = repo_root {
        load_order.push((
            CommandScope::Repo,
            root.to_path_buf(),
            root.join(".wfg.yaml"),
        ));
        load_order.push((
            CommandScope::Local,
            root.to_path_buf(),
            root.join(".wfg.local.yaml"),
        ));
    }

    for (scope, root, path) in load_order {
        if let Some((parsed, digest)) = load_scope_file(&root, &path, scope)? {
            if scope == CommandScope::Repo {
                registry.repo_yaml_sha256 = Some(digest);
            }
            for (name, entry) in parsed.commands {
                let cmd = entry_to_registered(name.clone(), entry, scope, &path)?;
                registry.all_entries.push(cmd.clone());
                registry.commands.insert(name, cmd);
            }
        }
    }

    Ok(registry)
}

fn split_top_level_then(tokens: &[ExprToken]) -> Result<Vec<Vec<ExprToken>>, String> {
    let mut stages: Vec<Vec<ExprToken>> = Vec::new();
    let mut current: Vec<ExprToken> = Vec::new();
    let mut paren_depth = 0usize;

    for tok in tokens {
        match tok {
            ExprToken::LParen => {
                paren_depth += 1;
                current.push(tok.clone());
            }
            ExprToken::RParen => {
                if paren_depth == 0 {
                    return Err("unmatched ')'".to_owned());
                }
                paren_depth -= 1;
                current.push(tok.clone());
            }
            ExprToken::Word(w) if paren_depth == 0 && w.eq_ignore_ascii_case("then") => {
                if current.is_empty() {
                    return Err("empty stage before 'then'".to_owned());
                }
                stages.push(std::mem::take(&mut current));
            }
            other => current.push(other.clone()),
        }
    }

    if paren_depth != 0 {
        return Err("missing closing ')'".to_owned());
    }
    if current.is_empty() {
        if stages.is_empty() {
            return Err("empty expression".to_owned());
        }
        return Err("empty stage after 'then'".to_owned());
    }
    stages.push(current);
    Ok(stages)
}

fn strip_leading_pr(tokens: &[ExprToken]) -> Result<(Option<u64>, &[ExprToken]), String> {
    if let Some(ExprToken::Word(first)) = tokens.first()
        && first.eq_ignore_ascii_case("pr")
        && let Some(ExprToken::Word(num_raw) | ExprToken::Str(num_raw)) = tokens.get(1)
    {
        let n: u64 = num_raw
            .parse()
            .map_err(|_| format!("invalid PR number '{num_raw}'"))?;
        if n == 0 {
            return Err("PR number must be positive".to_owned());
        }
        return Ok((Some(n), &tokens[2..]));
    }
    Ok((None, tokens))
}

fn token_value_str(tok: &ExprToken) -> Option<&str> {
    match tok {
        ExprToken::Word(s) | ExprToken::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

struct ExpandContext<'a> {
    registry: &'a CommandRegistry,
    active_stack: Vec<String>,
    stages: Vec<PlanStage>,
    uses_repo_scope: bool,
    seen_wake: bool,
    referenced_commands: Vec<(String, CommandScope)>,
    seen_commands: BTreeSet<(String, CommandScope)>,
}

impl<'a> ExpandContext<'a> {
    fn new(registry: &'a CommandRegistry) -> Self {
        Self {
            registry,
            active_stack: Vec::new(),
            stages: Vec::new(),
            uses_repo_scope: false,
            seen_wake: false,
            referenced_commands: Vec::new(),
            seen_commands: BTreeSet::new(),
        }
    }

    fn record_command(&mut self, cmd: &RegisteredCommand) {
        if cmd.scope == CommandScope::Repo {
            self.uses_repo_scope = true;
        }
        let key = (cmd.name.clone(), cmd.scope);
        if self.seen_commands.insert(key.clone()) {
            self.referenced_commands.push(key);
        }
    }

    fn push_stage(&mut self, stage: PlanStage) -> Result<(), String> {
        if self.stages.len() >= MAX_PLAN_STAGES {
            return Err(format!(
                "expanded plan exceeds maximum of {MAX_PLAN_STAGES} stages"
            ));
        }
        self.stages.push(stage);
        Ok(())
    }

    fn check_enter_command(&mut self, name: &str, depth: usize) -> Result<(), String> {
        if depth >= MAX_EXPANSION_DEPTH {
            return Err(format!(
                "command expansion depth exceeds limit of {MAX_EXPANSION_DEPTH} at '{name}'"
            ));
        }
        if let Some(pos) = self.active_stack.iter().position(|n| n == name) {
            let mut cycle: Vec<String> = self.active_stack[pos..].to_vec();
            cycle.push(name.to_owned());
            return Err(format!("cycle detected: {}", cycle.join(" -> ")));
        }
        self.active_stack.push(name.to_owned());
        Ok(())
    }

    fn leave_command(&mut self) {
        self.active_stack.pop();
    }

    fn expand_tokens_into_stages(
        &mut self,
        tokens: &[ExprToken],
        default_pr: Option<u64>,
        depth: usize,
    ) -> Result<(), String> {
        let stage_slices = split_top_level_then(tokens)?;
        for slice in stage_slices {
            self.expand_single_stage(&slice, default_pr, depth)?;
        }
        Ok(())
    }

    fn expand_single_stage(
        &mut self,
        tokens: &[ExprToken],
        inherited_pr: Option<u64>,
        depth: usize,
    ) -> Result<(), String> {
        if self.seen_wake {
            return Err(
                "'wake' is a terminal stage and cannot be followed by further stages".to_owned(),
            );
        }
        let (explicit_pr, rest) = strip_leading_pr(tokens)?;
        let stage_pr = explicit_pr.or(inherited_pr);

        if rest.is_empty() {
            return Err("incomplete stage after 'pr <n>'".to_owned());
        }

        // 1. Check if the stage is a single custom command invocation `<cmd> [arg...]`.
        if let Some(ExprToken::Word(cmd_name)) = rest.first()
            && let Some(cmd) = self.registry.commands.get(cmd_name)
        {
            let tail = &rest[1..];
            let tail_is_values = tail.iter().all(|t| token_value_str(t).is_some());
            let tail_has_operator = tail.iter().any(|t| {
                matches!(
                    t,
                    ExprToken::Word(w)
                        if OPERATOR_KEYWORDS.contains(&w.to_ascii_lowercase().as_str())
                )
            });

            if tail_is_values && !tail_has_operator {
                if tail.len() != cmd.params.len() {
                    return Err(format!(
                        "command '{cmd_name}' expects {} argument(s) ({}), got {}",
                        cmd.params.len(),
                        cmd.params.join(", "),
                        tail.len()
                    ));
                }
                let args: Vec<String> = tail
                    .iter()
                    .filter_map(|t| token_value_str(t).map(str::to_owned))
                    .collect();
                let cmd_clone = cmd.clone();
                self.record_command(&cmd_clone);
                self.check_enter_command(&cmd_clone.name, depth)?;
                let body_tokens = lex_tokens(&cmd_clone.run)?;
                let substituted =
                    substitute_params_in_tokens(&body_tokens, &cmd_clone.params, &args);
                let result = match substituted {
                    Ok(sub) => self.expand_tokens_into_stages(&sub, stage_pr, depth + 1),
                    Err(e) => Err(e),
                };
                self.leave_command();
                return result;
            }
        }

        // 2. Check if the stage is a built-in local action primitive.
        if let Some(action) = parse_builtin_action(rest)? {
            let pr_number = match action {
                LocalAction::Wake => {
                    self.seen_wake = true;
                    stage_pr
                }
                _ => Some(stage_pr.ok_or_else(|| {
                    format!(
                        "action '{}' requires a PR number (prefix with `pr <n>` or pass --pr <n>)",
                        action.kind_str()
                    )
                })?),
            };
            let stage_index = self.stages.len();
            return self.push_stage(PlanStage::Action {
                stage_index,
                pr_number,
                action,
            });
        }

        // 3. Otherwise treat as a wait expression stage (preserving leading `pr <n>` tokens
        //    so multi-PR boolean expressions like `pr 10 merged and pr 11 mergeable` work).
        let expanded_wait = self.expand_wait_expr_tokens(tokens, depth)?;
        let wait_str = serialize_tokens(&expanded_wait);
        let expr = parse_expr(&wait_str, inherited_pr).map_err(|e| e.to_string())?;
        let analysis = analyze_expr(&expr);
        let stage_index = self.stages.len();
        self.push_stage(PlanStage::Wait {
            stage_index,
            canonical: analysis.canonical,
            pr_numbers: analysis.referenced_prs,
            expr,
        })
    }

    fn expand_inline_wait_command(
        &mut self,
        cmd: &RegisteredCommand,
        args: &[String],
        explicit_pr: Option<u64>,
        depth: usize,
    ) -> Result<Vec<ExprToken>, String> {
        self.record_command(cmd);
        self.check_enter_command(&cmd.name, depth)?;
        let body_tokens = lex_tokens(&cmd.run)?;
        let substituted = substitute_params_in_tokens(&body_tokens, &cmd.params, args);
        let expanded_inner = match substituted {
            Ok(sub) => {
                let stages = split_top_level_then(&sub)?;
                for s in &stages {
                    let (_, s_rest) = strip_leading_pr(s)?;
                    if parse_builtin_action(s_rest)?.is_some() {
                        return Err(format!(
                            "local actions are only allowed as sequential 'then' stages, not inside boolean/temporal expressions (command '{}')",
                            cmd.name
                        ));
                    }
                }
                if stages.len() > 1 {
                    let mut inner_check = ExpandContext::new(self.registry);
                    inner_check.active_stack = self.active_stack.clone();
                    inner_check.expand_tokens_into_stages(&sub, Some(1), depth + 1)?;
                    if inner_check
                        .stages
                        .iter()
                        .any(|s| matches!(s, PlanStage::Action { .. }))
                    {
                        return Err(format!(
                            "local actions are only allowed as sequential 'then' stages, not inside boolean/temporal expressions (command '{}')",
                            cmd.name
                        ));
                    }
                }
                self.expand_wait_expr_tokens(&sub, depth + 1)
            }
            Err(e) => Err(e),
        };
        self.leave_command();

        let inner = expanded_inner?;
        if let Some(pr_num) = explicit_pr {
            let inner_str = serialize_tokens(&inner);
            let parsed = parse_expr(&inner_str, Some(pr_num)).map_err(|e| e.to_string())?;
            let formatted = format_expr(&parsed);
            return lex_tokens(&formatted);
        }
        Ok(inner)
    }

    fn expand_wait_expr_tokens(
        &mut self,
        tokens: &[ExprToken],
        depth: usize,
    ) -> Result<Vec<ExprToken>, String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum SkipMode {
            None,
            SingleToken,
            ValueList,
            CiState,
            ThreadsState,
            ReviewState,
            CommentState,
            QuietStream,
        }

        let mut out = Vec::with_capacity(tokens.len());
        let mut i = 0usize;
        let mut skip = SkipMode::None;
        let mut in_ci_clause = false;

        while i < tokens.len() {
            let tok = &tokens[i];
            match skip {
                SkipMode::SingleToken => {
                    out.push(tok.clone());
                    skip = SkipMode::None;
                    i += 1;
                    continue;
                }
                SkipMode::ValueList => {
                    out.push(tok.clone());
                    if i + 1 < tokens.len() && matches!(tokens[i + 1], ExprToken::Comma) {
                        out.push(tokens[i + 1].clone());
                        i += 2;
                        continue;
                    }
                    skip = SkipMode::None;
                    i += 1;
                    continue;
                }
                SkipMode::CiState => {
                    if let Some(v) = token_value_str(tok)
                        && matches!(
                            v.to_ascii_lowercase().as_str(),
                            "green" | "failed" | "complete"
                        )
                    {
                        out.push(tok.clone());
                        skip = SkipMode::None;
                        i += 1;
                        continue;
                    }
                    skip = SkipMode::None;
                }
                SkipMode::ThreadsState => {
                    if let Some(v) = token_value_str(tok)
                        && matches!(v.to_ascii_lowercase().as_str(), "resolved" | "open")
                    {
                        out.push(tok.clone());
                        skip = SkipMode::None;
                        i += 1;
                        continue;
                    }
                    skip = SkipMode::None;
                }
                SkipMode::ReviewState => {
                    if let Some(v) = token_value_str(tok)
                        && matches!(
                            v.to_ascii_lowercase().as_str(),
                            "approved" | "changes-requested" | "new"
                        )
                    {
                        out.push(tok.clone());
                        skip = SkipMode::None;
                        i += 1;
                        continue;
                    }
                    skip = SkipMode::None;
                }
                SkipMode::CommentState => {
                    if let Some(v) = token_value_str(tok)
                        && v.eq_ignore_ascii_case("new")
                    {
                        out.push(tok.clone());
                        skip = SkipMode::None;
                        i += 1;
                        continue;
                    }
                    skip = SkipMode::None;
                }
                SkipMode::QuietStream => {
                    out.push(tok.clone());
                    skip = SkipMode::None;
                    i += 1;
                    if let Some(ExprToken::Word(next_w)) = tokens.get(i)
                        && next_w.eq_ignore_ascii_case("for")
                    {
                        out.push(tokens[i].clone());
                        skip = SkipMode::SingleToken;
                        i += 1;
                    }
                    continue;
                }
                SkipMode::None => {}
            }

            if matches!(tok, ExprToken::LParen | ExprToken::RParen) {
                in_ci_clause = false;
                out.push(tok.clone());
                i += 1;
                continue;
            }

            if let ExprToken::Word(w) = tok {
                let lower = w.to_ascii_lowercase();
                if matches!(lower.as_str(), "and" | "or" | "not" | "then") {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    i += 1;
                    continue;
                }
                if lower == "fail-fast" && in_ci_clause {
                    out.push(tok.clone());
                    i += 1;
                    continue;
                }
                if lower == "pr" {
                    if let Some(num_tok) = tokens.get(i + 1)
                        && let Some(num_raw) = token_value_str(num_tok)
                        && let Ok(pr_num) = num_raw.parse::<u64>()
                        && pr_num > 0
                        && let Some(ExprToken::Word(cmd_name)) = tokens.get(i + 2)
                        && let Some(cmd) = self.registry.commands.get(cmd_name).cloned()
                    {
                        let needed = cmd.params.len();
                        let args_start = i + 3;
                        if args_start + needed > tokens.len() {
                            return Err(format!(
                                "command '{}' expects {} argument(s) ({})",
                                cmd.name,
                                needed,
                                cmd.params.join(", ")
                            ));
                        }
                        let mut args = Vec::with_capacity(needed);
                        for arg_tok in &tokens[args_start..args_start + needed] {
                            let Some(val) = token_value_str(arg_tok) else {
                                return Err(format!(
                                    "command '{}' expects {} plain argument value(s)",
                                    cmd.name, needed
                                ));
                            };
                            args.push(val.to_owned());
                        }
                        let inner =
                            self.expand_inline_wait_command(&cmd, &args, Some(pr_num), depth)?;
                        out.push(ExprToken::LParen);
                        out.extend(inner);
                        out.push(ExprToken::RParen);
                        i = args_start + needed;
                        continue;
                    }
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::SingleToken;
                    i += 1;
                    continue;
                }
                if lower == "ci" {
                    in_ci_clause = true;
                    out.push(tok.clone());
                    skip = SkipMode::CiState;
                    i += 1;
                    continue;
                }
                if lower == "threads" {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::ThreadsState;
                    i += 1;
                    continue;
                }
                if lower == "review" {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::ReviewState;
                    i += 1;
                    continue;
                }
                if lower == "comment" {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::CommentState;
                    i += 1;
                    continue;
                }
                if lower == "quiet" {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::QuietStream;
                    i += 1;
                    continue;
                }
                if matches!(
                    lower.as_str(),
                    "from" | "marker" | "for" | "within" | "otherwise"
                ) {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    skip = SkipMode::SingleToken;
                    i += 1;
                    continue;
                }
                if matches!(lower.as_str(), "except" | "await-check" | "exclude") {
                    out.push(tok.clone());
                    skip = SkipMode::ValueList;
                    i += 1;
                    continue;
                }
                if lower == "label" {
                    in_ci_clause = false;
                    out.push(tok.clone());
                    if let Some(mode_tok) = tokens.get(i + 1) {
                        out.push(mode_tok.clone());
                        skip = SkipMode::SingleToken;
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }

                if let Some(cmd) = self.registry.commands.get(w).cloned() {
                    let needed = cmd.params.len();
                    if i + needed >= tokens.len() {
                        return Err(format!(
                            "command '{}' expects {} argument(s) ({})",
                            cmd.name,
                            needed,
                            cmd.params.join(", ")
                        ));
                    }
                    let mut args = Vec::with_capacity(needed);
                    for arg_tok in &tokens[i + 1..i + 1 + needed] {
                        let Some(val) = token_value_str(arg_tok) else {
                            return Err(format!(
                                "command '{}' expects {} plain argument value(s)",
                                cmd.name, needed
                            ));
                        };
                        args.push(val.to_owned());
                    }

                    let inner = self.expand_inline_wait_command(&cmd, &args, None, depth)?;
                    out.push(ExprToken::LParen);
                    out.extend(inner);
                    out.push(ExprToken::RParen);
                    i += 1 + needed;
                    continue;
                }
            }

            out.push(tok.clone());
            i += 1;
        }
        Ok(out)
    }
}

fn parse_builtin_action(tokens: &[ExprToken]) -> Result<Option<LocalAction>, String> {
    let Some(ExprToken::Word(first)) = tokens.first() else {
        return Ok(None);
    };
    match first.to_ascii_lowercase().as_str() {
        "label" => {
            if let Some(ExprToken::Word(second)) = tokens.get(1)
                && second.eq_ignore_ascii_case("add")
            {
                if tokens.len() != 3 {
                    return Err("`label add` requires exactly one label name".to_owned());
                }
                let label = token_value_str(&tokens[2])
                    .ok_or_else(|| "`label add` expects a label name".to_owned())?;
                validate_label_arg(label)?;
                return Ok(Some(LocalAction::LabelAdd {
                    label: label.to_owned(),
                }));
            }
            Ok(None)
        }
        "request-review" => {
            if tokens.len() != 2 {
                return Err(
                    "`request-review` requires exactly one reviewer login or org/team".to_owned(),
                );
            }
            let reviewer = token_value_str(&tokens[1])
                .ok_or_else(|| "`request-review` expects a reviewer login".to_owned())?;
            validate_reviewer_arg(reviewer)?;
            Ok(Some(LocalAction::RequestReview {
                reviewer: reviewer.to_owned(),
            }))
        }
        "enqueue" => {
            if tokens.len() != 1 {
                return Err("`enqueue` does not accept arguments".to_owned());
            }
            Ok(Some(LocalAction::Enqueue))
        }
        "wake" => {
            if tokens.len() != 1 {
                return Err("`wake` does not accept arguments".to_owned());
            }
            Ok(Some(LocalAction::Wake))
        }
        _ => Ok(None),
    }
}

fn finalize_plan(ctx: ExpandContext<'_>) -> Result<ExpandedPlan, String> {
    if ctx.stages.is_empty() {
        return Err("expanded plan has no stages".to_owned());
    }
    let has_mutations = ctx
        .stages
        .iter()
        .any(|s| matches!(s, PlanStage::Action { action, .. } if action.is_mutation()));

    let mut prs: BTreeSet<u64> = BTreeSet::new();
    for stage in &ctx.stages {
        match stage {
            PlanStage::Wait { pr_numbers, .. } => {
                for &pr in pr_numbers {
                    if pr > 0 {
                        prs.insert(pr);
                    }
                }
            }
            PlanStage::Action { pr_number, .. } => {
                if let Some(pr) = *pr_number
                    && pr > 0
                {
                    prs.insert(pr);
                }
            }
        }
    }

    let canonical_stages =
        serde_json::to_vec(&ctx.stages).map_err(|e| format!("serialize plan stages: {e}"))?;
    let plan_digest = sha256_hex(&canonical_stages);

    Ok(ExpandedPlan {
        stages: ctx.stages,
        has_mutations,
        uses_repo_scope: ctx.uses_repo_scope,
        referenced_commands: ctx.referenced_commands,
        referenced_prs: prs.into_iter().collect(),
        plan_digest,
    })
}

/// Expand a registered custom command by name and positional arguments into a frozen `ExpandedPlan`.
pub fn expand_command(
    registry: &CommandRegistry,
    name: &str,
    args: &[String],
    default_pr: Option<u64>,
) -> Result<ExpandedPlan, String> {
    if default_pr == Some(0) {
        return Err("PR number must be positive".to_owned());
    }
    let cmd = registry
        .commands
        .get(name)
        .ok_or_else(|| format!("unknown command '{name}'"))?;
    if cmd.params.len() != args.len() {
        return Err(format!(
            "command '{name}' expects {} argument(s) ({}), got {}",
            cmd.params.len(),
            cmd.params.join(", "),
            args.len()
        ));
    }
    for v in args {
        validate_param_value(v)?;
    }

    let mut tokens = Vec::with_capacity(1 + args.len());
    tokens.push(ExprToken::Word(name.to_owned()));
    for a in args {
        tokens.push(ExprToken::Str(a.clone()));
    }

    let mut ctx = ExpandContext::new(registry);
    ctx.expand_tokens_into_stages(&tokens, default_pr, 0)?;
    finalize_plan(ctx)
}

/// Expand an expression (which may reference custom commands and local actions) into a frozen `ExpandedPlan`.
pub fn expand_expression(
    registry: &CommandRegistry,
    expression: &str,
    default_pr: Option<u64>,
) -> Result<ExpandedPlan, String> {
    if default_pr == Some(0) {
        return Err("PR number must be positive".to_owned());
    }
    let tokens = lex_tokens(expression)?;
    if tokens.is_empty() {
        return Err("empty expression".to_owned());
    }
    let mut ctx = ExpandContext::new(registry);
    ctx.expand_tokens_into_stages(&tokens, default_pr, 0)?;
    finalize_plan(ctx)
}

/// Infer context-appropriate placeholder parameter values for offline dry-validation.
#[must_use]
pub fn infer_dummy_args(params: &[String], body: &str) -> Vec<String> {
    let tokens = lex_tokens(body).unwrap_or_default();
    params
        .iter()
        .map(|param| {
            let needle = format!("${param}");
            let mut inferred = None;
            for pair in tokens.windows(2) {
                if let (ExprToken::Word(prev), ExprToken::Word(cur)) = (&pair[0], &pair[1])
                    && cur == &needle
                {
                    let lower = prev.to_ascii_lowercase();
                    inferred = Some(match lower.as_str() {
                        "for" | "within" => "2m",
                        "pr" => "1",
                        "quiet" => "review",
                        _ => "example_arg",
                    });
                    break;
                }
            }
            inferred.unwrap_or("example_arg").to_owned()
        })
        .collect()
}

/// Validate every command across all loaded scopes using context-aware placeholder argument values.
pub fn validate_registry(registry: &CommandRegistry) -> Vec<(String, CommandScope, String)> {
    let mut errors = Vec::new();
    for cmd in &registry.all_entries {
        let mut temp_registry = registry.clone();
        temp_registry.commands.insert(cmd.name.clone(), cmd.clone());
        let dummy_args = infer_dummy_args(&cmd.params, &cmd.run);
        if let Err(err) = expand_command(&temp_registry, &cmd.name, &dummy_args, Some(1)) {
            errors.push((cmd.name.clone(), cmd.scope, err));
        }
    }
    errors
}

#[derive(Debug, Clone, Default)]
struct ExtractedComments {
    header: Vec<String>,
    per_command: BTreeMap<String, Vec<String>>,
}

fn value_starts_block_scalar(after_colon: &str) -> bool {
    let trimmed = after_colon.trim_start();
    let token = trimmed.split('#').next().unwrap_or("").trim();
    matches!(token, "|" | ">" | "|-" | ">-" | "|+" | ">+")
}

fn extract_yaml_comments(existing: &str) -> ExtractedComments {
    let mut out = ExtractedComments::default();
    let mut in_commands = false;
    let mut pending: Vec<String> = Vec::new();
    let mut key_indent: Option<usize> = None;
    let mut block_scalar_parent_indent: Option<usize> = None;

    for line in existing.lines() {
        let trimmed = line.trim();
        if !in_commands {
            if trimmed == "commands:" || trimmed.starts_with("commands:") {
                out.header = std::mem::take(&mut pending);
                in_commands = true;
                continue;
            }
            if trimmed.starts_with('#') || trimmed.is_empty() {
                pending.push(line.to_owned());
            }
            continue;
        }

        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        if let Some(parent_ind) = block_scalar_parent_indent {
            if indent > parent_ind {
                continue;
            }
            block_scalar_parent_indent = None;
        }

        if trimmed.starts_with('#') {
            if key_indent.is_none_or(|ki| indent <= ki) {
                pending.push(line.to_owned());
            }
            continue;
        }

        if indent == 0 {
            break;
        }

        let target_indent = *key_indent.get_or_insert(indent);
        if indent == target_indent {
            if let Some((raw_key, after_colon)) = trimmed.split_once(':') {
                let key = raw_key.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() && !pending.is_empty() {
                    out.per_command
                        .insert(key.to_owned(), std::mem::take(&mut pending));
                } else {
                    pending.clear();
                }
                if value_starts_block_scalar(after_colon) {
                    block_scalar_parent_indent = Some(indent);
                }
            } else {
                pending.clear();
            }
        } else {
            pending.clear();
            if let Some((_, after_colon)) = trimmed.split_once(':')
                && value_starts_block_scalar(after_colon)
            {
                block_scalar_parent_indent = Some(indent);
            }
        }
    }

    while out.header.last().is_some_and(|l| l.trim().is_empty()) {
        out.header.pop();
    }
    out
}

fn yaml_scalar(val: &str) -> String {
    serde_json::to_string(val).unwrap_or_else(|_| format!("\"{val}\""))
}

fn format_commands_yaml(
    commands: &BTreeMap<String, CommandEntryYaml>,
    comments: &ExtractedComments,
) -> String {
    let mut out = String::new();
    for line in &comments.header {
        out.push_str(line);
        out.push('\n');
    }
    if !comments.header.is_empty() {
        out.push('\n');
    }
    out.push_str("commands:");
    if commands.is_empty() {
        out.push_str(" {}\n");
        return out;
    }
    out.push('\n');

    for (name, entry) in commands {
        if let Some(cmd_comments) = comments.per_command.get(name) {
            for cline in cmd_comments {
                let trimmed = cline.trim_start();
                out.push_str("  ");
                out.push_str(trimmed);
                out.push('\n');
            }
        }
        match entry {
            CommandEntryYaml::Expr(run) => {
                if run.contains('\n') {
                    out.push_str(&format!("  {name}: |\n"));
                    for rline in run.lines() {
                        out.push_str("    ");
                        out.push_str(rline);
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!("  {name}: {}\n", yaml_scalar(run)));
                }
            }
            CommandEntryYaml::Full(full) => {
                out.push_str(&format!("  {name}:\n"));
                if !full.params.is_empty() {
                    let list = full
                        .params
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.push_str(&format!("    params: [{list}]\n"));
                }
                if let Some(desc) = &full.description {
                    out.push_str(&format!("    description: {}\n", yaml_scalar(desc)));
                }
                if full.run.contains('\n') {
                    out.push_str("    run: |\n");
                    for rline in full.run.lines() {
                        out.push_str("      ");
                        out.push_str(rline);
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!("    run: {}\n", yaml_scalar(&full.run)));
                }
            }
        }
    }
    out
}

pub fn write_commands_file_atomic(
    root: &Path,
    path: &Path,
    scope: CommandScope,
    commands: &BTreeMap<String, CommandEntryYaml>,
    existing_text: Option<&str>,
) -> Result<(), String> {
    let _ =
        check_path_chain_not_symlink(root, path).map_err(|e| format!("{}: {e}", path.display()))?;
    let comments = existing_text.map(extract_yaml_comments).unwrap_or_default();
    let rendered = format_commands_yaml(commands, &comments);
    // Self-verify the rendered YAML round-trips through CommandsFileYaml before writing.
    serde_yaml_ng::from_str::<CommandsFileYaml>(&rendered)
        .map_err(|e| format!("internal YAML verification failed: {e}"))?;
    let write_res = match scope {
        CommandScope::Personal => {
            write_file_atomic_mode(path, rendered.as_bytes(), scope.file_mode())
        }
        CommandScope::Repo | CommandScope::Local => {
            write_file_atomic_in_user_dir(path, rendered.as_bytes(), scope.file_mode())
        }
    };
    write_res.map_err(|e: MuxError| format!("{}: {e}", path.display()))
}

pub fn register_command(
    paths: &HostPaths,
    repo_root: Option<&Path>,
    scope: CommandScope,
    name: &str,
    params: Vec<String>,
    description: Option<String>,
    run: &str,
) -> Result<PathBuf, String> {
    validate_command_name(name)?;
    validate_params_list(&params)?;
    let trimmed_run = run.trim();
    validate_declared_params_in_body(trimmed_run, &params)?;

    let (root, path) = scope_file_path(paths, repo_root, scope)?;
    if scope == CommandScope::Local {
        ensure_local_yaml_not_git_tracked(&root)?;
    }

    // Validate syntax, references, cycles, depth, stages, and action placement BEFORE touching disk.
    let mut candidate_registry = load_registry(paths, repo_root)?;
    let clean_desc = description
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty());
    candidate_registry.commands.insert(
        name.to_owned(),
        RegisteredCommand {
            name: name.to_owned(),
            scope,
            source_path: path.clone(),
            params: params.clone(),
            description: clean_desc.clone(),
            run: trimmed_run.to_owned(),
        },
    );
    let dummy_args = infer_dummy_args(&params, trimmed_run);
    expand_command(&candidate_registry, name, &dummy_args, Some(1))
        .map_err(|e| format!("command '{name}' failed validation: {e}"))?;

    let exists = check_path_chain_not_symlink(&root, &path)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let (existing_text, mut file_yaml) = if exists {
        let raw = read_scope_bytes(&root, &path, scope)?;
        let text = String::from_utf8(raw)
            .map_err(|e| format!("{}: file must be valid UTF-8: {e}", path.display()))?;
        let parsed: CommandsFileYaml = if text.trim().is_empty() {
            CommandsFileYaml {
                commands: BTreeMap::new(),
            }
        } else {
            serde_yaml_ng::from_str(&text)
                .map_err(|e| format!("{}: invalid YAML: {e}", path.display()))?
        };
        (Some(text), parsed)
    } else {
        (
            None,
            CommandsFileYaml {
                commands: BTreeMap::new(),
            },
        )
    };

    let entry = if params.is_empty() && clean_desc.is_none() {
        CommandEntryYaml::Expr(trimmed_run.to_owned())
    } else {
        CommandEntryYaml::Full(CommandFullYaml {
            params,
            description: clean_desc,
            run: trimmed_run.to_owned(),
        })
    };

    file_yaml.commands.insert(name.to_owned(), entry);
    write_commands_file_atomic(
        &root,
        &path,
        scope,
        &file_yaml.commands,
        existing_text.as_deref(),
    )?;
    Ok(path)
}

pub fn unregister_command(
    paths: &HostPaths,
    repo_root: Option<&Path>,
    scope: CommandScope,
    name: &str,
) -> Result<(PathBuf, bool), String> {
    let (root, path) = scope_file_path(paths, repo_root, scope)?;
    if scope == CommandScope::Local {
        ensure_local_yaml_not_git_tracked(&root)?;
    }
    let exists = check_path_chain_not_symlink(&root, &path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !exists {
        return Ok((path, false));
    }
    let raw = read_scope_bytes(&root, &path, scope)?;
    let text = String::from_utf8(raw)
        .map_err(|e| format!("{}: file must be valid UTF-8: {e}", path.display()))?;
    let mut parsed: CommandsFileYaml = if text.trim().is_empty() {
        CommandsFileYaml {
            commands: BTreeMap::new(),
        }
    } else {
        serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("{}: invalid YAML: {e}", path.display()))?
    };
    let removed = parsed.commands.remove(name).is_some();
    if removed {
        write_commands_file_atomic(&root, &path, scope, &parsed.commands, Some(&text))?;
    }
    Ok((path, removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn make_paths(tmp: &Path) -> HostPaths {
        let home = tmp.join("home");
        let xdg_cfg = tmp.join("xdg_config");
        let xdg_state = tmp.join("xdg_state");
        HostPaths::from_roots_with_state(&home, &xdg_cfg, &xdg_state)
    }

    #[test]
    fn bidirectional_register_edit_precedence_and_comment_preservation() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        // Personal command (0600).
        let p_path = register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Personal,
            "my-wait",
            vec![],
            None,
            "ci green",
        )
        .expect("register personal");
        assert_eq!(
            fs::symlink_metadata(&p_path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Repo command (0644) with comments preserved across updates and unregister.
        let r_path = repo_root.join(".wfg.yaml");
        fs::write(
            &r_path,
            "# Top repository header comment\n\ncommands:\n  # Comment for ready-for-review\n  ready-for-review: |\n    ci green except \"Gate: *\"\n    and threads resolved\n    and quiet review for 2m\n",
        )
        .expect("write .wfg.yaml");

        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "request-review",
            vec!["reviewer".to_owned()],
            Some("Add reviewer label".to_owned()),
            "label add $reviewer",
        )
        .expect("register repo cmd");
        assert_eq!(
            fs::symlink_metadata(&r_path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let updated_text = fs::read_to_string(&r_path).expect("read .wfg.yaml");
        assert!(updated_text.contains("# Top repository header comment"));
        assert!(updated_text.contains("# Comment for ready-for-review"));

        // Precedence: local > repo > personal.
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "my-wait",
            vec![],
            None,
            "threads resolved",
        )
        .expect("register repo override");
        let reg = load_registry(&paths, Some(&repo_root)).expect("load");
        assert_eq!(reg.commands["my-wait"].scope, CommandScope::Repo);
        assert!(reg.repo_yaml_sha256.is_some());

        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Local,
            "my-wait",
            vec![],
            None,
            "mergeable",
        )
        .expect("register local override");
        let reg2 = load_registry(&paths, Some(&repo_root)).expect("load2");
        assert_eq!(reg2.commands["my-wait"].scope, CommandScope::Local);
        assert_eq!(reg2.commands["my-wait"].run, "mergeable");

        // Local file mode is 0600.
        let l_path = repo_root.join(".wfg.local.yaml");
        assert_eq!(
            fs::symlink_metadata(&l_path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Expand parameterized command + review-cycle chain.
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "review-cycle",
            vec![],
            None,
            "ready-for-review\nthen request-review review-bot\nthen review from review-bot",
        )
        .expect("register review-cycle");
        let reg3 = load_registry(&paths, Some(&repo_root)).expect("load3");
        let plan = expand_command(&reg3, "review-cycle", &[], Some(42)).expect("expand");
        assert_eq!(plan.stages.len(), 3);
        assert!(plan.has_mutations);
        assert!(plan.uses_repo_scope);
        assert!(matches!(
            &plan.stages[1],
            PlanStage::Action {
                stage_index: 1,
                pr_number: Some(42),
                action: LocalAction::LabelAdd { label }
            } if label == "review-bot"
        ));

        // Unregister preserves remaining comments.
        let (_, removed) =
            unregister_command(&paths, Some(&repo_root), CommandScope::Repo, "my-wait")
                .expect("unregister");
        assert!(removed);
        let after_unreg = fs::read_to_string(&r_path).expect("read after unregister");
        assert!(after_unreg.contains("# Top repository header comment"));
        assert!(after_unreg.contains("# Comment for ready-for-review"));
        assert!(!after_unreg.contains("my-wait:"));
    }

    #[test]
    fn enforces_reserved_names_cycles_depth_stages_params_and_injection() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir");

        // Reserved names rejected, but `request-review` allowed!
        for bad in [
            "setup", "ready", "ci", "trust", "pr", "chain", "and", "enqueue", "wake",
        ] {
            assert!(
                validate_command_name(bad).is_err(),
                "expected reject for {bad}"
            );
        }
        assert!(validate_command_name("request-review").is_ok());

        // Undeclared $param rejected at register time.
        assert!(
            register_command(
                &paths,
                Some(&repo_root),
                CommandScope::Repo,
                "bad-param",
                vec!["a".to_owned()],
                None,
                "label add $b",
            )
            .is_err()
        );

        // Parameter injection payloads rejected.
        for bad_val in [
            "foo and ci failed",
            "foo; rm -rf /",
            "$(whoami)",
            "a) or (ci green",
            "has space",
            "has\"quote",
            "has'quote",
            "and",
            "or",
            "then",
            "a\nb",
            "",
        ] {
            assert!(
                validate_param_value(bad_val).is_err(),
                "expected param value rejection for {bad_val:?}"
            );
        }

        // Cycle detection: a -> b -> a.
        fs::write(repo_root.join(".wfg.yaml"), "commands:\n  a: b\n  b: a\n").expect("write cycle");
        let cycle_reg = load_registry(&paths, Some(&repo_root)).expect("load cycle");
        let cycle_err =
            expand_command(&cycle_reg, "a", &[], Some(1)).expect_err("must reject cycle");
        assert!(cycle_err.contains("cycle detected"), "got: {cycle_err}");

        // Depth > 8 rejected.
        let mut depth_yaml = String::from("commands:\n  d0: ci green\n");
        for i in 1..=10 {
            depth_yaml.push_str(&format!("  d{i}: d{}\n", i - 1));
        }
        fs::write(repo_root.join(".wfg.yaml"), &depth_yaml).expect("write depth");
        let depth_reg = load_registry(&paths, Some(&repo_root)).expect("load depth");
        let depth_err =
            expand_command(&depth_reg, "d10", &[], Some(1)).expect_err("must reject depth > 8");
        assert!(depth_err.contains("depth"), "got: {depth_err}");

        // Stage count > 16 rejected.
        let many_stages = (0..17)
            .map(|i| format!("label add s{i}"))
            .collect::<Vec<_>>()
            .join(" then ");
        fs::write(
            repo_root.join(".wfg.yaml"),
            format!("commands:\n  too-many: \"{many_stages}\"\n"),
        )
        .expect("write stages");
        let stage_reg = load_registry(&paths, Some(&repo_root)).expect("load stages");
        let stage_err = expand_command(&stage_reg, "too-many", &[], Some(1))
            .expect_err("must reject >16 stages");
        assert!(stage_err.contains("16"), "got: {stage_err}");

        // Local action inside boolean expression rejected.
        fs::write(
            repo_root.join(".wfg.yaml"),
            "commands:\n  act:\n    params: [r]\n    run: label add $r\n  bad-bool: act foo and ci green\n",
        )
        .expect("write bad-bool");
        let bool_reg = load_registry(&paths, Some(&repo_root)).expect("load bad-bool");
        let bool_err = expand_command(&bool_reg, "bad-bool", &[], Some(1))
            .expect_err("must reject action in bool");
        assert!(bool_err.contains("sequential"), "got: {bool_err}");

        // Arity mismatch rejected.
        let arity_err =
            expand_command(&bool_reg, "act", &[], Some(1)).expect_err("must reject arity mismatch");
        assert!(arity_err.contains("expects 1 argument"), "got: {arity_err}");
    }

    #[test]
    fn rejects_symlinked_and_group_writable_command_files() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        let real_yaml = tmp.path().join("real.yaml");
        fs::write(&real_yaml, "commands:\n  ok: ci green\n").expect("write real");

        // Symlinked .wfg.yaml rejected.
        let repo_link = repo_root.join(".wfg.yaml");
        symlink(&real_yaml, &repo_link).expect("symlink .wfg.yaml");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
        fs::remove_file(&repo_link).expect("rm link");

        // Symlinked .wfg.local.yaml rejected.
        let local_link = repo_root.join(".wfg.local.yaml");
        symlink(&real_yaml, &local_link).expect("symlink .wfg.local.yaml");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
        fs::remove_file(&local_link).expect("rm link");

        // Group-writable .wfg.local.yaml rejected.
        fs::write(&local_link, "commands:\n  ok: ci green\n").expect("write local");
        fs::set_permissions(&local_link, fs::Permissions::from_mode(0o664)).expect("chmod 0664");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
        fs::remove_file(&local_link).expect("rm local");

        // Symlinked personal commands.yaml rejected.
        fs::create_dir_all(&paths.config_dir).expect("mkdir config");
        symlink(&real_yaml, &paths.commands_path).expect("symlink commands.yaml");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
        fs::remove_file(&paths.commands_path).expect("rm personal link");

        // Non-0600 personal commands.yaml (e.g. 0644) rejected.
        fs::set_permissions(&paths.config_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        fs::write(&paths.commands_path, "commands:\n  ok: ci green\n").expect("write personal");
        fs::set_permissions(&paths.commands_path, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
        fs::remove_file(&paths.commands_path).expect("rm personal");

        // Non-0600 .wfg.local.yaml (e.g. 0640) rejected.
        fs::write(&local_link, "commands:\n  ok: ci green\n").expect("write local 0640");
        fs::set_permissions(&local_link, fs::Permissions::from_mode(0o640)).expect("chmod 0640");
        assert!(load_registry(&paths, Some(&repo_root)).is_err());
    }

    #[test]
    fn refuses_git_tracked_local_yaml_on_load_and_register() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        assert!(
            StdCommand::new("git")
                .args(["init", "-q"])
                .current_dir(&repo_root)
                .status()
                .expect("git init")
                .success()
        );
        let local_path = repo_root.join(".wfg.local.yaml");
        fs::write(&local_path, "commands:\n  sneaky: label add pwn\n").expect("write local");
        fs::set_permissions(&local_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert!(
            StdCommand::new("git")
                .args(["add", ".wfg.local.yaml"])
                .current_dir(&repo_root)
                .status()
                .expect("git add")
                .success()
        );

        let load_err =
            load_registry(&paths, Some(&repo_root)).expect_err("must reject tracked local yaml");
        assert!(load_err.contains("git-tracked"), "got: {load_err}");

        let reg_err = register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Local,
            "new-cmd",
            vec![],
            None,
            "ci green",
        )
        .expect_err("must reject register into tracked local yaml");
        assert!(reg_err.contains("git-tracked"), "got: {reg_err}");
    }

    #[test]
    fn register_validates_before_touching_disk_and_infers_context_dummies() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");
        let repo_yaml = repo_root.join(".wfg.yaml");

        // Invalid syntax, unknown command, cycle, depth > 8, stages > 16, action in bool must not write file.
        let bad_cases = [
            ("bad-syn", "not valid syntax here"),
            ("bad-ref", "nonexistent-cmd"),
            ("self-cyc", "self-cyc"),
            ("bad-bool", "label add foo and ci green"),
        ];
        for (name, body) in bad_cases {
            assert!(
                register_command(
                    &paths,
                    Some(&repo_root),
                    CommandScope::Repo,
                    name,
                    vec![],
                    None,
                    body,
                )
                .is_err(),
                "expected reject for {name}: {body}"
            );
            assert!(
                !repo_yaml.exists(),
                "register failure for {name} must not create .wfg.yaml"
            );
        }
        let many_stages = (0..17)
            .map(|i| format!("label add s{i}"))
            .collect::<Vec<_>>()
            .join(" then ");
        assert!(
            register_command(
                &paths,
                Some(&repo_root),
                CommandScope::Repo,
                "too-many",
                vec![],
                None,
                &many_stages,
            )
            .is_err()
        );
        assert!(!repo_yaml.exists());

        // Context-aware dummy inference for duration, PR, and quiet stream.
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "hold-ci",
            vec!["dur".to_owned()],
            None,
            "ci green for $dur",
        )
        .expect("register parameterized duration");
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "wait-pr",
            vec!["target".to_owned()],
            None,
            "pr $target merged",
        )
        .expect("register parameterized pr");
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "quiet-stream",
            vec!["stream".to_owned()],
            None,
            "quiet $stream for 2m",
        )
        .expect("register parameterized quiet stream");

        let reg = load_registry(&paths, Some(&repo_root)).expect("load valid parameterized");
        assert!(validate_registry(&reg).is_empty());
    }

    #[test]
    fn sequence_collapsing_compound_pr_cmd_subkeywords_wake_and_comments() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = make_paths(tmp.path());
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        // Unique IDs across repeated predicates and timers when collapsing to Sequence.
        let reg0 = load_registry(&paths, Some(&repo_root)).expect("empty reg");
        let dup_reviews =
            expand_expression(&reg0, "review from alice then review from bob", Some(42))
                .expect("expand dup reviews");
        assert!(dup_reviews.as_single_wait_expr().is_some());

        let dup_timers = expand_expression(
            &reg0,
            "ci green for 1m then threads resolved for 1m",
            Some(42),
        )
        .expect("expand dup timers");
        assert!(dup_timers.as_single_wait_expr().is_some());

        // Compound `pr <n> <custom-cmd>` expansion.
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "my-wait",
            vec![],
            None,
            "ci green and threads resolved",
        )
        .expect("register my-wait");
        // Custom commands named after predicate sub-keywords must not corrupt built-in predicates!
        for subkw in ["green", "resolved", "checks"] {
            register_command(
                &paths,
                Some(&repo_root),
                CommandScope::Repo,
                subkw,
                vec![],
                None,
                "draft",
            )
            .expect("register subkw command");
        }
        let reg = load_registry(&paths, Some(&repo_root)).expect("load reg");
        let compound =
            expand_expression(&reg, "pr 42 my-wait and pr 43 mergeable", None).expect("compound");
        assert_eq!(compound.referenced_prs, vec![42, 43]);

        let unaffected = expand_expression(
            &reg,
            "ci green and threads resolved and quiet checks for 2m",
            Some(42),
        )
        .expect("subkeywords preserved");
        assert!(!unaffected.has_mutations);
        assert!(
            matches!(&unaffected.stages[0], PlanStage::Wait { canonical, .. } if !canonical.contains("draft")),
            "expected built-in subkeywords untouched, got {:?}",
            unaffected.stages[0]
        );

        // PR-less wake has pr_number: None, wake is terminal, and default_pr == Some(0) rejected.
        let wake_plan = expand_expression(&reg, "wake", None).expect("pr-less wake");
        assert!(matches!(
            &wake_plan.stages[0],
            PlanStage::Action {
                pr_number: None,
                action: LocalAction::Wake,
                ..
            }
        ));
        assert!(wake_plan.referenced_prs.is_empty());
        assert!(
            expand_expression(&reg, "wake then ci green", Some(1))
                .expect_err("stage after wake must fail")
                .contains("terminal")
        );
        assert!(
            expand_command(&reg, "my-wait", &[], Some(0))
                .expect_err("--pr 0 must fail")
                .contains("positive")
        );

        // Comment preservation with CommandFullYaml and multi-line block scalars containing ':'.
        let r_path = repo_root.join(".wfg.yaml");
        fs::write(
            &r_path,
            "# Header\n\ncommands:\n  # Keep full comment\n  full-cmd:\n    params: [r]\n    # Sub-key comment should not leak\n    description: \"Desc\"\n    run: |\n      ci green except \"Gate: alpha\"\n      # inside scalar comment\n      and threads resolved\n  # Keep next comment\n  next-cmd: ci green\n",
        )
        .expect("write complex comments");
        register_command(
            &paths,
            Some(&repo_root),
            CommandScope::Repo,
            "added-cmd",
            vec![],
            None,
            "mergeable",
        )
        .expect("register added-cmd");
        let after = fs::read_to_string(&r_path).expect("read after");
        assert!(after.contains("# Keep full comment"));
        assert!(after.contains("# Keep next comment"));
        assert!(!after.contains("# Sub-key comment should not leak"));
        // `# inside scalar comment` stays inside `full-cmd`'s `run` body, never extracted above `next-cmd`.
        let next_pos = after.find("  next-cmd:").expect("next-cmd present");
        let keep_next_pos = after
            .find("# Keep next comment")
            .expect("keep next present");
        let between = &after[keep_next_pos..next_pos];
        assert!(!between.contains("# inside scalar comment"));
    }
}
