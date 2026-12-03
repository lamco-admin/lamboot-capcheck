//! Verification probes - exercised separately from domain modules so they
//! can be invoked independently and unit-tested in isolation.

pub mod bls;
pub mod cmdline_drift;
pub mod esp_free_space;
pub mod lvm_thin_root;
pub mod mok_db_consistency;
pub mod nvram_round_trip;
pub mod sbat_in_efi;

pub trait VerificationProbe {
    fn name(&self) -> &'static str;
    fn run(&self, ctx: &crate::ctx::Context) -> serde_json::Value;
}
