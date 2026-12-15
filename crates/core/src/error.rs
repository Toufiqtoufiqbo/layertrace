use thiserror::Error;

/// Errors produced by shared primitives.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid hex string: {0}")]
    InvalidHex(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type CoreResult<T> = Result<T, CoreError>;
