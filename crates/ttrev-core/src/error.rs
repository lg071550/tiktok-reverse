use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid argument: {0}")]
    InvalidInput(String),

    #[error("unknown build spec: {0}")]
    UnknownBuild(String),

    #[error("build spec parse error: {0}")]
    BuildParse(String),

    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("url parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("unsupported challenge task version: {0}")]
    UnsupportedTaskVersion(u32),

    #[error("invalid pkcs7 padding")]
    BadPadding,

    #[error("cipher error: {0}")]
    Cipher(String),

    #[error("wire decode error: {0}")]
    Wire(String),

    #[error("device identity mismatch: {0}")]
    DeviceMismatch(String),
}

pub type CoreResult<T, E = CoreError> = std::result::Result<T, E>;
