//! Error types per SDS-8 §19.
//!
//! `CapcheckError` is a closed enum (no `#[non_exhaustive]`) so consumers
//! can `match` exhaustively against current variants. Adding a variant is
//! a minor version bump.

use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, CapcheckError>;

#[derive(Error, Debug)]
pub enum CapcheckError {
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Required input not available: {what} — try --offline-bundle")]
    InputUnavailable { what: String },

    #[error("Invalid efivars data at {path}: {detail}")]
    EfivarsParse { path: PathBuf, detail: String },

    #[error("ACPI table {name} checksum mismatch (computed {computed:#x}, expected 0)")]
    AcpiChecksum { name: String, computed: u32 },

    #[error("TPM device {path} unavailable: {detail}")]
    TpmUnavailable { path: PathBuf, detail: String },

    #[error("Quirks DB validation failed: {detail}")]
    QuirksDb { detail: String },

    #[error("Plugin {name} protocol error: {detail}")]
    PluginProtocol { name: String, detail: String },

    #[error("Baseline schema version {file:?} not supported (got {got}, expected {expected})")]
    BaselineSchemaVersion {
        file: PathBuf,
        got: u32,
        expected: u32,
    },

    #[error("Verification probe {probe} timed out after {seconds}s")]
    ProbeTimeout { probe: String, seconds: u64 },

    #[error("Internal: {detail}")]
    Internal { detail: String },
}

impl CapcheckError {
    /// Map an error variant to the canonical exit code per SDS-8 §4.6.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Io { .. } => 1,
            Self::InputUnavailable { .. } => 7,
            Self::EfivarsParse { .. } => 1,
            Self::AcpiChecksum { .. } => 8,   // verification failure
            Self::TpmUnavailable { .. } => 3, // not-applicable on this system
            Self::QuirksDb { .. } => 1,
            Self::PluginProtocol { .. } => 1,
            Self::BaselineSchemaVersion { .. } => 7,
            Self::ProbeTimeout { .. } => 1,
            Self::Internal { .. } => 1,
        }
    }
}
