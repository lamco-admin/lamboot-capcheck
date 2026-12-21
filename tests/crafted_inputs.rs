//! Hostile firmware variables, as a target root or bundle handed to the tool
//! might carry them. Every one must finish promptly without panicking.

#![expect(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use lamboot_capcheck::{Context, DomainName, verify_only};

const SHIM: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SECURITY_DB: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// An EFI_SIGNATURE_LIST header after the 4-byte efivarfs attribute prefix.
fn signature_list(list_size: u32, header_size: u32, sig_size: u32, tail: &[u8]) -> Vec<u8> {
    let mut v = vec![7, 0, 0, 0];
    v.extend_from_slice(&[0xa5; 16]);
    v.extend_from_slice(&list_size.to_le_bytes());
    v.extend_from_slice(&header_size.to_le_bytes());
    v.extend_from_slice(&sig_size.to_le_bytes());
    v.extend_from_slice(tail);
    v
}

fn root_with_var(name: &str, bytes: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sys/firmware/efi/efivars").join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    dir
}

fn verify(root: &Path, domain: DomainName) {
    let ctx = Context::from_target_root(root).unwrap();
    verify_only(&ctx, &[domain]).unwrap();
}

/// 28 + 0xFFFFFFE4 wraps to zero in u32, which used to let a list of size
/// zero pass the length guard and never advance the read offset.
const WRAPPING_HEADER: u32 = 0xFFFF_FFE4;

#[test]
fn a_signature_list_whose_header_size_wraps_the_length_check_terminates() {
    let var = signature_list(0, WRAPPING_HEADER, 17, &[0; 64]);
    let root = root_with_var(&format!("MokListRT-{SHIM}"), &var);
    verify(root.path(), DomainName::ShimMok);
}

#[test]
fn a_first_signature_list_with_a_huge_header_does_not_panic_the_cert_check() {
    let var = signature_list(0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, &[0; 64]);
    let root = root_with_var(&format!("db-{SECURITY_DB}"), &var);
    verify(root.path(), DomainName::SecureBoot);
}

#[test]
fn mok_and_db_consistency_survive_oversized_lists() {
    let dir = tempfile::tempdir().unwrap();
    let efivars = dir.path().join("sys/firmware/efi/efivars");
    std::fs::create_dir_all(&efivars).unwrap();
    let var = signature_list(0xFFFF_FFFF, WRAPPING_HEADER, 17, &[0; 64]);
    std::fs::write(efivars.join(format!("db-{SECURITY_DB}")), &var).unwrap();
    std::fs::write(efivars.join(format!("MokListRT-{SHIM}")), &var).unwrap();
    std::fs::write(
        efivars.join(format!("SecureBoot-{GLOBAL}")),
        [7, 0, 0, 0, 1],
    )
    .unwrap();
    verify(dir.path(), DomainName::ShimMok);
    verify(dir.path(), DomainName::SecureBoot);
}
