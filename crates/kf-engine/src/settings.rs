//! Settings of the whole process that the steps read. The names are those of the Node runner.
//!
//! A value that makes no sense is an error when the worker starts (`check`), not a silent default.

use std::sync::OnceLock;

const MB: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// For one request to a language model.
    pub llm_request_timeout_ms: u64,
    /// After the first attempt.
    pub llm_max_retries: usize,
    pub vector_store_cap: usize,
    pub vector_buckets_per_org: usize,
    pub vector_max_bytes: usize,
    pub pgvector_connect_timeout_ms: u64,
    pub pgvector_statement_timeout_ms: u64,
    pub dns_timeout_ms: u64,
    pub azure_blob_download_max_bytes: usize,
    pub box_download_max_bytes: usize,
    pub dropbox_download_max_bytes: usize,
    pub gcs_download_max_bytes: usize,
    pub gdrive_download_max_bytes: usize,
}

impl Settings {
    fn read(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let number = |name: &str, default: u64, min: u64, max: u64| match lookup(name).as_deref().map(str::trim) {
            None | Some("") => Ok(default),
            Some(text) => match text.parse::<u64>() {
                Ok(number) if (min..=max).contains(&number) => Ok(number),
                _ => Err(format!("env {name}='{text}' must be a whole number from {min} to {max}")),
            },
        };
        let day = 24 * 60 * 60 * 1000;
        let bytes = |name: &str, default: u64| number(name, default, 1, 1024 * MB).map(|bytes| bytes as usize);
        Ok(Self {
            llm_request_timeout_ms: number("LLM_REQUEST_TIMEOUT_MS", 180_000, 1, day)?,
            llm_max_retries: number("LLM_MAX_RETRIES", 1, 0, 20)? as usize,
            vector_store_cap: number("IN_MEMORY_VECTOR_STORE_CAP", 10_000, 1, 100_000_000)? as usize,
            vector_buckets_per_org: number("IN_MEMORY_VECTOR_MAX_BUCKETS_PER_ORG", 100, 1, 1_000_000)? as usize,
            vector_max_bytes: (number("IN_MEMORY_VECTOR_MAX_MB", 64, 1, 1024 * 1024)? * MB) as usize,
            pgvector_connect_timeout_ms: number("PGVECTOR_CONNECT_TIMEOUT_MS", 15_000, 1, day)?,
            pgvector_statement_timeout_ms: number("PGVECTOR_STATEMENT_TIMEOUT_MS", 60_000, 1, day)?,
            dns_timeout_ms: number("PINNED_HOST_DNS_TIMEOUT_MS", 5_000, 1, 600_000)?,
            azure_blob_download_max_bytes: bytes("AZURE_BLOB_DOWNLOAD_MAX_BYTES", 100 * MB)?,
            box_download_max_bytes: bytes("BOX_DOWNLOAD_MAX_BYTES", 50 * MB)?,
            dropbox_download_max_bytes: bytes("DROPBOX_DOWNLOAD_MAX_BYTES", 100 * MB)?,
            gcs_download_max_bytes: bytes("GCS_DOWNLOAD_MAX_BYTES", 5 * MB)?,
            gdrive_download_max_bytes: bytes("GDRIVE_DOWNLOAD_MAX_BYTES", 5 * MB)?,
        })
    }
}

fn from_environment() -> &'static Result<Settings, String> {
    static READ: OnceLock<Result<Settings, String>> = OnceLock::new();
    READ.get_or_init(|| Settings::read(|name| std::env::var(name).ok()))
}

/// For the start of the worker: what is wrong in the environment.
pub fn check() -> Result<(), String> {
    from_environment().as_ref().map(drop).map_err(Clone::clone)
}

/// The settings of this process, read once. The defaults where nobody asked `check`.
pub fn settings() -> &'static Settings {
    static DEFAULTS: OnceLock<Settings> = OnceLock::new();
    from_environment().as_ref().unwrap_or_else(|_| DEFAULTS.get_or_init(|| Settings::read(|_| None).expect("the defaults are right")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_defaults_and_mistakes() {
        let with = |pairs: &'static [(&str, &str)]| Settings::read(move |name| pairs.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()));
        let defaults = with(&[]).unwrap();
        assert_eq!((defaults.llm_request_timeout_ms, defaults.llm_max_retries, defaults.vector_max_bytes), (180_000, 1, 64 << 20));
        assert_eq!(with(&[("LLM_MAX_RETRIES", " "), ("PGVECTOR_STATEMENT_TIMEOUT_MS", "")]).unwrap(), defaults);
        let set = with(&[("LLM_REQUEST_TIMEOUT_MS", "5000"), ("LLM_MAX_RETRIES", "0"), ("IN_MEMORY_VECTOR_MAX_MB", " 8 "), ("GDRIVE_DOWNLOAD_MAX_BYTES", "7")]).unwrap();
        assert_eq!((set.llm_request_timeout_ms, set.llm_max_retries, set.vector_max_bytes, set.gdrive_download_max_bytes), (5000, 0, 8 << 20, 7));
        for (name, value) in [("LLM_REQUEST_TIMEOUT_MS", "0"), ("LLM_MAX_RETRIES", "-1"), ("IN_MEMORY_VECTOR_STORE_CAP", "abc"), ("BOX_DOWNLOAD_MAX_BYTES", "5MB")] {
            let error = Settings::read(|asked| (asked == name).then(|| value.to_string())).unwrap_err();
            assert!(error.contains(name) && error.contains(value), "{error}");
        }
    }
}
