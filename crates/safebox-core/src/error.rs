use thiserror::Error;

#[derive(Debug, Error)]
pub enum SafeBoxError {
    #[error("environment variable '{0}' is not set or invalid")]
    MissingEnv(&'static str),

    #[error("container '{0}' not found")]
    ContainerNotFound(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("refusing to follow reparse point / symlink / junction: {0}")]
    ReparsePointRejected(String),

    #[error("isolation check failed: {0}")]
    IsolationFailed(String),

    #[error("Win32 API '{api}' failed: {source}")]
    Win32 {
        api: &'static str,
        source: windows::core::Error,
    },

    #[error("Win32 API '{api}' failed with error code {code}")]
    Win32Code { api: &'static str, code: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SafeBoxError>;

impl SafeBoxError {
    pub fn win32(api: &'static str, err: windows::core::Error) -> Self {
        Self::Win32 { api, source: err }
    }

    pub fn win32_code(api: &'static str, code: u32) -> Self {
        Self::Win32Code { api, code }
    }
}
