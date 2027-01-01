use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use serde::{Deserialize, Serialize};
use wfg_mux::{
    MuxError, read_secure_file_0600, verify_secure_dir, write_file_atomic_0600,
    write_file_atomic_mode,
};
use wfg_proto::parse::{parse_github_repo_from_remote, validate_gateway_url, validate_machine_key};
use zeroize::Zeroizing;

use crate::docs::EMBEDDED_SKILL_MD;

pub const DEFAULT_GATEWAY_URL: &str = "https://api.waitforgit.dev";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credentials {
    pub api_key: String,
    pub gateway_url: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub login: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("api_key", &"[REDACTED]")
            .field("gateway_url", &self.gateway_url)
            .field("key_id", &self.key_id)
            .field("login", &self.login)
            .field("mode", &self.mode)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub home_dir: PathBuf,
    pub xdg_config_dir: PathBuf,
    pub xdg_state_dir: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub credentials_path: PathBuf,
    pub commands_path: PathBuf,
    pub trusted_repos_path: PathBuf,
    pub intents_path: PathBuf,
    pub agents_skill_path: PathBuf,
    pub claude_skill_path: PathBuf,
    pub scro_env_paths: Vec<PathBuf>,
}

impl HostPaths {
    #[must_use]
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let xdg_config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let xdg_state = std::env::var_os("XDG_STATE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("state"));
        Self::from_roots_with_state(&home, &xdg_config, &xdg_state)
    }

    #[cfg(test)]
    #[must_use]
    pub fn from_roots(home: &Path, xdg_config: &Path) -> Self {
        let xdg_state = home.join(".local").join("state");
        Self::from_roots_with_state(home, xdg_config, &xdg_state)
    }

    #[must_use]
    pub fn from_roots_with_state(home: &Path, xdg_config: &Path, xdg_state: &Path) -> Self {
        let config_dir = xdg_config.join("wfg");
        let state_dir = xdg_state.join("wfg");
        let credentials_path = config_dir.join("credentials.json");
        let commands_path = config_dir.join("commands.yaml");
        let trusted_repos_path = config_dir.join("trusted-repos.json");
        let intents_path = state_dir.join("intents.json");
        let agents_skill_path = home
            .join(".agents")
            .join("skills")
            .join("wfg")
            .join("SKILL.md");
        let claude_skill_path = home
            .join(".claude")
            .join("skills")
            .join("wfg")
            .join("SKILL.md");
        let mut scro_env_paths = vec![xdg_config.join("scro").join("env")];
        let home_scro = home.join(".config").join("scro").join("env");
        if home_scro != scro_env_paths[0] {
            scro_env_paths.push(home_scro);
        }
        Self {
            home_dir: home.to_path_buf(),
            xdg_config_dir: xdg_config.to_path_buf(),
            xdg_state_dir: xdg_state.to_path_buf(),
            config_dir,
            state_dir,
            credentials_path,
            commands_path,
            trusted_repos_path,
            intents_path,
            agents_skill_path,
            claude_skill_path,
            scro_env_paths,
        }
    }

    #[must_use]
    pub fn skill_targets(&self) -> [(&Path, &Path); 2] {
        [
            (&self.home_dir, &self.agents_skill_path),
            (&self.home_dir, &self.claude_skill_path),
        ]
    }
}

/// Check that no path component strictly below `root` up to and including `target`
/// is a symlink (and that existing intermediate components are directories, and
/// an existing leaf is a regular file).
///
/// Returns `Ok(true)` if `target` exists as a regular file, `Ok(false)` if absent.
pub fn check_path_chain_not_symlink(root: &Path, target: &Path) -> Result<bool, MuxError> {
    let rel = target.strip_prefix(root).unwrap_or(target);
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return Err(MuxError::Security(format!(
            "invalid target path {}",
            target.display()
        )));
    }
    let mut cur = if target.starts_with(root) {
        root.to_path_buf()
    } else {
        PathBuf::new()
    };
    let last_idx = components.len() - 1;
    for (idx, comp) in components.iter().enumerate() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MuxError::Security(format!(
                        "refusing symlink path component {}",
                        cur.display()
                    )));
                }
                if idx < last_idx {
                    if !meta.file_type().is_dir() {
                        return Err(MuxError::Security(format!(
                            "expected directory at {}",
                            cur.display()
                        )));
                    }
                } else if !meta.file_type().is_file() {
                    return Err(MuxError::Security(format!(
                        "refusing non-regular file target {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(MuxError::Io(format!("stat {}: {e}", cur.display()))),
        }
    }
    Ok(true)
}

/// Detect whether `scro` is configured or available on `PATH`.
#[must_use]
pub fn detect_scro(paths: &HostPaths) -> ScroStatus {
    let env_file = paths.scro_env_paths.iter().find(|p| p.exists()).cloned();
    let binary_in_path = std::env::var_os("PATH")
        .is_some_and(|raw| std::env::split_paths(&raw).any(|dir| dir.join("scro").is_file()));
    ScroStatus {
        detected: env_file.is_some() || binary_in_path,
        env_file,
        binary_in_path,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScroStatus {
    pub detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    pub binary_in_path: bool,
}

/// Load credentials preferring `WFG_API_KEY` (and optional `WFG_GATEWAY_URL`)
/// from the environment before falling back to the local `0600` credentials file.
pub fn load_runtime_credentials(paths: &HostPaths) -> Result<(Zeroizing<String>, String), String> {
    let env_key = std::env::var("WFG_API_KEY")
        .ok()
        .map(|s| Zeroizing::new(s.trim().to_owned()))
        .filter(|s| !s.is_empty());
    let env_url = std::env::var("WFG_GATEWAY_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(key) = env_key {
        validate_machine_key(&key).map_err(|e| e.to_string())?;
        let gw = match env_url {
            Some(u) => validate_gateway_url(&u).map_err(|e| e.to_string())?,
            None => load_credentials_file(paths)
                .map(|c| c.gateway_url)
                .unwrap_or_else(|_| DEFAULT_GATEWAY_URL.to_owned()),
        };
        return Ok((key, gw));
    }

    let creds = load_credentials_file(paths)?;
    let gw = match env_url {
        Some(u) => validate_gateway_url(&u).map_err(|e| e.to_string())?,
        None => creds.gateway_url,
    };
    Ok((Zeroizing::new(creds.api_key), gw))
}

pub fn load_credentials_file(paths: &HostPaths) -> Result<Credentials, String> {
    let exists = check_path_chain_not_symlink(&paths.xdg_config_dir, &paths.credentials_path)
        .map_err(|e| e.to_string())?;
    if !exists {
        return Err(format!(
            "credentials file not found at {}; run `wfg setup` or set WFG_API_KEY",
            paths.credentials_path.display()
        ));
    }
    let raw =
        Zeroizing::new(read_secure_file_0600(&paths.credentials_path).map_err(|e| e.to_string())?);
    let mut creds: Credentials = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "invalid credentials JSON at {}: {e}",
            paths.credentials_path.display()
        )
    })?;
    validate_machine_key(&creds.api_key).map_err(|e| e.to_string())?;
    creds.gateway_url = validate_gateway_url(&creds.gateway_url).map_err(|e| e.to_string())?;
    Ok(creds)
}

pub fn save_credentials_file(paths: &HostPaths, creds: &Credentials) -> Result<(), MuxError> {
    validate_machine_key(&creds.api_key).map_err(|e| MuxError::Security(e.to_string()))?;
    validate_gateway_url(&creds.gateway_url).map_err(|e| MuxError::Security(e.to_string()))?;
    let _ = check_path_chain_not_symlink(&paths.xdg_config_dir, &paths.credentials_path)?;
    let payload = Zeroizing::new(
        serde_json::to_vec_pretty(creds)
            .map_err(|e| MuxError::Protocol(format!("serialize credentials: {e}")))?,
    );
    write_file_atomic_0600(&paths.credentials_path, &payload)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SkillState {
    Current,
    Missing,
    Drifted,
    Symlinked,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillInstallOutcome {
    pub path: String,
    pub state: SkillState,
}

/// Atomically install embedded `SKILL.md` into target paths, strictly refusing
/// to follow or overwrite symlinks at either the file or any ancestor directory.
pub fn install_skill_files(paths: &HostPaths) -> Vec<SkillInstallOutcome> {
    paths
        .skill_targets()
        .into_iter()
        .map(|(root, target)| match install_one_skill(root, target) {
            Ok(()) => SkillInstallOutcome {
                path: target.display().to_string(),
                state: SkillState::Current,
            },
            Err(MuxError::Security(msg)) if msg.contains("symlink") => SkillInstallOutcome {
                path: target.display().to_string(),
                state: SkillState::Symlinked,
            },
            Err(err) => SkillInstallOutcome {
                path: target.display().to_string(),
                state: SkillState::Error(err.to_string()),
            },
        })
        .collect()
}

fn install_one_skill(root: &Path, target: &Path) -> Result<(), MuxError> {
    let _ = check_path_chain_not_symlink(root, target)?;
    write_file_atomic_mode(target, EMBEDDED_SKILL_MD.as_bytes(), 0o644)
}

/// Inspect installed skill files for missing, drifted, or symlinked state.
#[must_use]
pub fn check_skill_drift(paths: &HostPaths) -> Vec<SkillInstallOutcome> {
    paths
        .skill_targets()
        .into_iter()
        .map(|(root, target)| {
            let path_str = target.display().to_string();
            match check_path_chain_not_symlink(root, target) {
                Ok(false) => SkillInstallOutcome {
                    path: path_str,
                    state: SkillState::Missing,
                },
                Ok(true) => match fs::read_to_string(target) {
                    Ok(contents) if contents == EMBEDDED_SKILL_MD => SkillInstallOutcome {
                        path: path_str,
                        state: SkillState::Current,
                    },
                    Ok(_) => SkillInstallOutcome {
                        path: path_str,
                        state: SkillState::Drifted,
                    },
                    Err(e) => SkillInstallOutcome {
                        path: path_str,
                        state: SkillState::Error(e.to_string()),
                    },
                },
                Err(MuxError::Security(msg)) if msg.contains("symlink") => SkillInstallOutcome {
                    path: path_str,
                    state: SkillState::Symlinked,
                },
                Err(err) => SkillInstallOutcome {
                    path: path_str,
                    state: SkillState::Error(err.to_string()),
                },
            }
        })
        .collect()
}

/// Check that no path component strictly below `root` up to and including `dir`
/// is a symlink and that every existing component is a directory.
///
/// Returns `Ok(true)` if `dir` exists as a directory, `Ok(false)` if absent.
pub fn check_dir_chain_not_symlink(root: &Path, dir: &Path) -> Result<bool, MuxError> {
    let rel = dir.strip_prefix(root).unwrap_or(dir);
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return Err(MuxError::Security(format!(
            "invalid directory path {}",
            dir.display()
        )));
    }
    let mut cur = if dir.starts_with(root) {
        root.to_path_buf()
    } else {
        PathBuf::new()
    };
    for comp in components {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MuxError::Security(format!(
                        "refusing symlink path component {}",
                        cur.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(MuxError::Security(format!(
                        "expected directory at {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(MuxError::Io(format!("stat {}: {e}", cur.display()))),
        }
    }
    Ok(true)
}

/// Remove non-symlink installed skill files (and optionally purge config/credentials).
pub fn uninstall_files(paths: &HostPaths, purge: bool) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut skipped = Vec::new();

    for (root, target) in paths.skill_targets() {
        match check_path_chain_not_symlink(root, target) {
            Ok(true) => match fs::remove_file(target) {
                Ok(()) => removed.push(target.display().to_string()),
                Err(e) => skipped.push(format!("{}: {e}", target.display())),
            },
            Ok(false) => {}
            Err(err) => skipped.push(format!("{}: {err}", target.display())),
        }
    }

    if purge {
        for (root, target) in paths.skill_targets() {
            if let Some(skill_dir) = target.parent()
                && matches!(check_dir_chain_not_symlink(root, skill_dir), Ok(true))
                && fs::remove_dir(skill_dir).is_ok()
            {
                removed.push(skill_dir.display().to_string());
            }
        }
        let config_targets = [
            paths.credentials_path.clone(),
            paths.commands_path.clone(),
            paths.trusted_repos_path.clone(),
            paths.config_dir.join("trusted-repos.json.lock"),
        ];
        for file_path in config_targets {
            match check_path_chain_not_symlink(&paths.xdg_config_dir, &file_path) {
                Ok(true) => match fs::remove_file(&file_path) {
                    Ok(()) => removed.push(file_path.display().to_string()),
                    Err(e) => skipped.push(format!("{}: {e}", file_path.display())),
                },
                Ok(false) => {}
                Err(err) => skipped.push(format!("{}: {err}", file_path.display())),
            }
        }
        let state_targets = [
            paths.intents_path.clone(),
            paths.state_dir.join("intents.json.lock"),
        ];
        for file_path in state_targets {
            match check_path_chain_not_symlink(&paths.xdg_state_dir, &file_path) {
                Ok(true) => match fs::remove_file(&file_path) {
                    Ok(()) => removed.push(file_path.display().to_string()),
                    Err(e) => skipped.push(format!("{}: {e}", file_path.display())),
                },
                Ok(false) => {}
                Err(err) => skipped.push(format!("{}: {err}", file_path.display())),
            }
        }
        if verify_secure_dir(&paths.config_dir).is_ok() && fs::remove_dir(&paths.config_dir).is_ok()
        {
            removed.push(paths.config_dir.display().to_string());
        }
        if verify_secure_dir(&paths.state_dir).is_ok() && fs::remove_dir(&paths.state_dir).is_ok() {
            removed.push(paths.state_dir.display().to_string());
        }
    }

    (removed, skipped)
}

/// Resolve the canonical git repository top-level directory starting at `start_dir` (or CWD).
#[must_use]
pub fn detect_git_root(start_dir: Option<&Path>) -> Option<PathBuf> {
    let mut cmd = StdCommand::new("git");
    cmd.args(["rev-parse", "--show-toplevel"]);
    if let Some(dir) = start_dir {
        cmd.current_dir(dir);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    fs::canonicalize(&path).ok().or(Some(path))
}

/// Resolve `owner/repo` from `git remote get-url origin` in `dir` (or the current directory).
pub fn detect_repo_from_git_in(dir: Option<&Path>) -> Result<String, String> {
    let mut cmd = StdCommand::new("git");
    cmd.args(["remote", "get-url", "origin"]);
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to run git remote get-url origin: {e}"))?;
    if !output.status.success() {
        return Err(
            "could not determine repository from git remote origin; pass --repo".to_owned(),
        );
    }
    let remote = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    parse_github_repo_from_remote(&remote).map_err(|e| e.to_string())
}

/// Resolve `owner/repo` from `git remote get-url origin` in the current directory.
pub fn detect_repo_from_git() -> Result<String, String> {
    detect_repo_from_git_in(None)
}

#[must_use]
pub fn check_config_permissions(paths: &HostPaths) -> (bool, String) {
    let raw = std::env::var("WFG_API_KEY").ok();
    check_config_permissions_with_env_key(paths, raw.as_deref())
}

#[must_use]
pub fn check_config_permissions_with_env_key(
    paths: &HostPaths,
    env_api_key: Option<&str>,
) -> (bool, String) {
    let env_state = env_api_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|trimmed| {
            validate_machine_key(trimmed).map_err(|e| format!("invalid WFG_API_KEY: {e}"))
        });
    if let Some(Err(msg)) = env_state {
        return (false, msg);
    }
    let has_valid_env_key = matches!(env_state, Some(Ok(())));
    match verify_secure_dir(&paths.config_dir) {
        Ok(()) => {}
        Err(MuxError::NotFound(_)) => {
            if has_valid_env_key {
                return (
                    true,
                    "WFG_API_KEY set in environment (no local credentials.json)".to_owned(),
                );
            }
            return (
                false,
                "not configured; run wfg setup or set WFG_API_KEY".to_owned(),
            );
        }
        Err(err) => return (false, err.to_string()),
    }
    match check_path_chain_not_symlink(&paths.xdg_config_dir, &paths.credentials_path) {
        Ok(false) => {
            if has_valid_env_key {
                return (
                    true,
                    "config dir 0700; using WFG_API_KEY from environment".to_owned(),
                );
            }
            return (
                false,
                "not configured; run wfg setup or set WFG_API_KEY".to_owned(),
            );
        }
        Err(err) => return (false, err.to_string()),
        Ok(true) => {}
    }
    match read_secure_file_0600(&paths.credentials_path) {
        Ok(_) => (true, "config dir 0700 and credentials.json 0600".to_owned()),
        Err(MuxError::NotFound(_)) => {
            if has_valid_env_key {
                (
                    true,
                    "config dir 0700; using WFG_API_KEY from environment".to_owned(),
                )
            } else {
                (
                    false,
                    "not configured; run wfg setup or set WFG_API_KEY".to_owned(),
                )
            }
        }
        Err(err) => (false, err.to_string()),
    }
}
