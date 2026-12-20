//! Error type for the whole crate.

use thiserror::Error;

/// Everything that can go wrong while building or running a [`crate::Gate`].
#[derive(Debug, Error)]
pub enum Error {
    /// A detection rule's regular expression failed to compile.
    #[error("rule `{rule}` has an invalid pattern: {source}")]
    Pattern {
        /// Rule identifier.
        rule: &'static str,
        /// Underlying regex error.
        #[source]
        source: regex::Error,
    },
    /// The input exceeds the configured size limit.
    #[error("input is {len} bytes, limit is {max}")]
    InputTooLarge {
        /// Input length in bytes.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// Invalid configuration value.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// Transport error talking to the judge model.
    #[error("judge request failed: {0}")]
    JudgeHttp(#[from] reqwest::Error),
    /// The judge answered, but not with a usable verdict.
    #[error("judge returned an unusable response: {0}")]
    JudgeResponse(String),
}
