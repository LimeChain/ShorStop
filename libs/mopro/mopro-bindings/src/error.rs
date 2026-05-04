#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum MoproError {
    #[error("CircomError: {0}")]
    CircomError(String),
    #[error("Halo2Error: {0}")]
    Halo2Error(String),
    #[error("NoirError: {0}")]
    NoirError(String),
    #[error("GnarkError: {0}")]
    GnarkError(String),
    #[error("Plonky3Error: {0}")]
    Plonky3Error(String),
    #[error("BiniusError: {0}")]
    BiniusError(String),
    /// Tokio's blocking-pool join failed (worker thread panicked or was
    /// cancelled). Distinct from the proof-system errors above so callers
    /// can tell "the prover crashed" from "the proof was rejected".
    #[error("WorkerError: {0}")]
    WorkerError(String),
}
