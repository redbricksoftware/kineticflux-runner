//! Who this On-Prem Agent is: a file with its session and its key, that only its owner can read. The Node agent has the same.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use super::key::AgentKey;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credentials {
    pub agent_id: String,
    pub session_token: String,
    pub cloud_url: String,
    pub sse_url: String,
    pub registered_at: String,
    /// Until when the session counts. Without it there is no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// How many runs at once, if the cloud has said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
    /// Without it the agent gets no stored secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key: Option<AgentKey>,
}

const DEFAULT_PATH: &str = "~/.runner-agent/credentials";

/// `AGENT_SESSION_TOKEN_FILE`, or the place in the home folder.
pub fn path() -> Result<PathBuf, String> {
    let set = std::env::var("AGENT_SESSION_TOKEN_FILE").ok().filter(|path| !path.is_empty());
    let path = set.as_deref().unwrap_or(DEFAULT_PATH);
    match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            let home = std::env::home_dir().ok_or("There is no home folder. Set AGENT_SESSION_TOKEN_FILE to the full path of the credentials file.")?;
            Ok(home.join(rest.trim_start_matches('/')))
        }
        _ => Ok(PathBuf::from(path)),
    }
}

impl Credentials {
    pub fn read() -> Result<Self, String> {
        Self::read_from(&path()?)
    }

    fn read_from(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let problem = |e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => format!("This On-Prem Agent is not registered: there is no {shown}. Register it first with: kf-worker agent register --agent-id <id> --cloud-url <url>"),
            _ => format!("The credentials at {shown} cannot be read: {e}"),
        };
        refuse_open_file(path, &std::fs::metadata(path).map_err(problem)?)?;
        let text = std::fs::read_to_string(path).map_err(problem)?;
        // The place of a mistake, and not what is there.
        let credentials: Self = serde_json::from_str(&text)
            .map_err(|e| format!("The credentials at {shown} are damaged (line {}, column {}). Register the agent again with: kf-worker agent register", e.line(), e.column()))?;
        credentials.check().map_err(|field| format!("The credentials at {shown} are damaged ({field}). Register the agent again with: kf-worker agent register"))?;
        Ok(credentials)
    }

    /// The first field that cannot be right.
    pub fn check(&self) -> Result<(), &'static str> {
        let rules = [
            ("agentId", !self.agent_id.is_empty()),
            ("sessionToken", !self.session_token.is_empty() && self.session_token.bytes().all(|b| b.is_ascii_graphic())),
            ("cloudUrl", Url::parse(&self.cloud_url).is_ok()),
            ("sseUrl", Url::parse(&self.sse_url).is_ok()),
            ("registeredAt", !self.registered_at.is_empty()),
            ("maxConcurrent", self.max_concurrent != Some(0)),
            ("expiresAt", self.expires_at.as_deref().is_none_or(|at| at.ends_with('Z') && expiry(at).is_some())),
            ("agentKey", self.agent_key.as_ref().is_none_or(AgentKey::is_usable)),
        ];
        rules.iter().find(|(_, fits)| !fits).map_or(Ok(()), |(field, _)| Err(field))
    }

    pub fn is_expired(&self) -> bool {
        self.expires_at.as_deref().and_then(expiry).is_some_and(|at| at <= chrono::Utc::now())
    }

    pub fn write(&self) -> Result<(), String> {
        self.write_to(&path()?)
    }

    fn write_to(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).expect("credentials are JSON");
        // A file of its own first: an agent that is enrolled again must not lose its session when this is interrupted.
        let mut fresh = path.as_os_str().to_owned();
        fresh.push(format!(".{}", uuid::Uuid::new_v4()));
        let fresh = PathBuf::from(fresh);
        let written = (|| {
            make_private_folder(path.parent().unwrap_or(Path::new(".")))?;
            let mut file = new_private_file(&fresh)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&fresh, path)
        })();
        written.map_err(|e: std::io::Error| {
            let _ = std::fs::remove_file(&fresh);
            format!("{} cannot be written: {e}", path.display())
        })
    }
}

fn expiry(at: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(at).ok()
}

#[cfg(unix)]
fn refuse_open_file(path: &Path, about: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = about.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        return Ok(());
    }
    let path = path.display();
    Err(format!(
        "Refusing to load credentials at {path}: file mode {mode:03o} is group/other-accessible. It must be 0600 (owner-only). Fix with: chmod 600 {path}"
    ))
}

#[cfg(unix)]
fn make_private_folder(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

#[cfg(unix)]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

// On Windows the folder of the user decides who can read it.
#[cfg(not(unix))]
fn refuse_open_file(_: &Path, _: &std::fs::Metadata) -> Result<(), String> {
    Ok(())
}

#[cfg(not(unix))]
fn make_private_folder(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

#[cfg(not(unix))]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create_new(true).open(path)
}
