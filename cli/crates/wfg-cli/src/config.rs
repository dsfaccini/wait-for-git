use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use serde::{Deserialize, Serialize};
use wfg_mux::{
    MuxError, check_not_symlink_target, current_euid, verify_secure_dir, write_file_atomic_0600,
    write_file_atomic_mode,
};
use wfg_proto::parse::parse_github_repo_from_remote;

use crate::docs::EMBEDDED_SKILL_MD;

pub const DEFAULT_GATEWAY_URL: &str = "https://waitforgit.dev";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub config_dir: PathBuf,
    pub credentials_path: PathBuf,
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
        Self::from_roots(&home, &xdg_config)
    }

    #[must_use]
    pub fn from_roots(home: &Path, xdg_config: &Path) -> Self {
        let config_dir = xdg_config.join("wfg");
        let credentials_path = config_dir.join("credentials.json");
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
            config_dir,
            credentials_path,
            agents_skill_path,
            claude_skill_path,
            scro_env_paths,
        }
    }

    #[must_use]
    pub fn skill_targets(&self) -> [&Path; 2] {
        [&self.agents_skill_path, &self.claude_skill_path]
    }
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
pub fn load_runtime_credentials(paths: &HostPaths) -> Result<(String, String), String> {
    let env_key = std::env::var("WFG_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_url = std::env::var("WFG_GATEWAY_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(key) = env_key {
        let gw = match env_url {
            Some(u) => u,
            None => load_credentials_file(&paths.credentials_path)
                .map(|c| c.gateway_url)
                .unwrap_or_else(|_| DEFAULT_GATEWAY_URL.to_owned()),
        };
        return Ok((key, gw));
    }

    let creds = load_credentials_file(&paths.credentials_path)?;
    Ok((creds.api_key, env_url.unwrap_or(creds.gateway_url)))
}

pub fn load_credentials_file(path: &Path) -> Result<Credentials, String> {
    let exists = check_not_symlink_target(path).map_err(|e| e.to_string())?;
    if !exists {
        return Err(format!(
            "credentials file not found at {}; run `wfg setup` or set WFG_API_KEY",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "credentials file {} has insecure mode {mode:04o} (expected 0600)",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let creds: Credentials = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid credentials JSON at {}: {e}", path.display()))?;
    if creds.api_key.trim().is_empty() {
        return Err("credentials file contains empty apiKey".to_owned());
    }
    Ok(creds)
}

pub fn save_credentials_file(path: &Path, creds: &Credentials) -> Result<(), MuxError> {
    if creds.api_key.starts_with("ghu_") {
        return Err(MuxError::Security(
            "refusing to persist raw GitHub OAuth token (ghu_)".to_owned(),
        ));
    }
    let payload = serde_json::to_vec_pretty(creds)
        .map_err(|e| MuxError::Protocol(format!("serialize credentials: {e}")))?;
    write_file_atomic_0600(path, &payload)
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
/// to follow or overwrite symlinks at either the file or its parent directory.
pub fn install_skill_files(paths: &HostPaths) -> Vec<SkillInstallOutcome> {
    paths
        .skill_targets()
        .into_iter()
        .map(|target| match install_one_skill(target) {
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

fn install_one_skill(target: &Path) -> Result<(), MuxError> {
    // Reject symlink on target AND any ancestor immediately above it before creating dirs.
    let mut cursor = target.parent();
    while let Some(dir) = cursor {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return Err(MuxError::Security(format!(
                "refusing symlink skill directory {}",
                dir.display()
            )));
        }
        // Only check up to 3 levels above the file (skill dir, skills dir, .agents/.claude).
        if dir
            .file_name()
            .is_some_and(|n| n == ".agents" || n == ".claude")
        {
            break;
        }
        cursor = dir.parent();
    }
    let _ = check_not_symlink_target(target)?;
    write_file_atomic_mode(target, EMBEDDED_SKILL_MD.as_bytes(), 0o644)
}

/// Inspect installed skill files for missing, drifted, or symlinked state.
#[must_use]
pub fn check_skill_drift(paths: &HostPaths) -> Vec<SkillInstallOutcome> {
    paths
        .skill_targets()
        .into_iter()
        .map(|target| {
            let path_str = target.display().to_string();
            match check_not_symlink_target(target) {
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

/// Remove non-symlink installed skill files (and optionally purge config/credentials).
pub fn uninstall_files(paths: &HostPaths, purge: bool) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut skipped = Vec::new();

    for target in paths.skill_targets() {
        match check_not_symlink_target(target) {
            Ok(true) => match fs::remove_file(target) {
                Ok(()) => removed.push(target.display().to_string()),
                Err(e) => skipped.push(format!("{}: {e}", target.display())),
            },
            Ok(false) => {}
            Err(err) => skipped.push(format!("{}: {err}", target.display())),
        }
    }

    if purge {
        match check_not_symlink_target(&paths.credentials_path) {
            Ok(true) => match fs::remove_file(&paths.credentials_path) {
                Ok(()) => removed.push(paths.credentials_path.display().to_string()),
                Err(e) => skipped.push(format!("{}: {e}", paths.credentials_path.display())),
            },
            Ok(false) => {}
            Err(err) => skipped.push(format!("{}: {err}", paths.credentials_path.display())),
        }
        if verify_secure_dir(&paths.config_dir).is_ok() && fs::remove_dir(&paths.config_dir).is_ok()
        {
            removed.push(paths.config_dir.display().to_string());
        }
    }

    (removed, skipped)
}

/// Resolve `owner/repo` from `git remote get-url origin` in the current directory.
pub fn detect_repo_from_git() -> Result<String, String> {
    let output = StdCommand::new("git")
        .args(["remote", "get-url", "origin"])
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

#[must_use]
pub fn check_config_permissions(paths: &HostPaths) -> (bool, String) {
    match verify_secure_dir(&paths.config_dir) {
        Ok(()) => {}
        Err(MuxError::Security(msg)) if msg.contains("No such file") => {
            return (
                true,
                "config dir not created yet (using env or pending setup)".to_owned(),
            );
        }
        Err(err) => return (false, err.to_string()),
    }
    match fs::symlink_metadata(&paths.credentials_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return (false, "credentials.json is a symlink (refused)".to_owned());
            }
            let euid = current_euid();
            if std::os::unix::fs::MetadataExt::uid(&meta) != euid {
                return (
                    false,
                    format!("credentials.json owned by wrong uid (expected {euid})"),
                );
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return (
                    false,
                    format!("credentials.json mode is {mode:04o} (expected 0600)"),
                );
            }
            (true, "config dir 0700 and credentials.json 0600".to_owned())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
            true,
            "config dir 0700 (no local credentials.json)".to_owned(),
        ),
        Err(e) => (false, format!("stat credentials.json: {e}")),
    }
}
