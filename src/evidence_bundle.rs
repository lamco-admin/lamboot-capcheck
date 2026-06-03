//! `evidence-bundle` subcommand: Microsoft shim-review evidence per
//! SDS-8 §17. Produces a directory containing:
//!
//!   - report.json (full audit, schema v1)
//!   - secure-boot/PK.esl, KEK.esl, db.esl, dbx.esl (raw EFI_SIGNATURE_LISTs)
//!   - shim/MokListRT, MokListXRT, MokListTrustedRT, SbatLevelRT (raw bytes)
//!   - tpm/PCR-0..7-SHA256.txt
//!   - acpi/{table}.bin (FADT/MADT/MCFG/DMAR/TPM2)
//!   - manifest.json (file inventory + SHA-256 hashes)
//!
//! All paths are copy-without-redaction (the evidence is meant to be uploaded
//! as-is to Microsoft).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::Result;
use crate::ctx::Context;
use crate::error::CapcheckError;

pub fn build(ctx: &Context, output_dir: impl AsRef<Path>) -> Result<()> {
    let out = output_dir.as_ref();
    fs::create_dir_all(out).map_err(|source| CapcheckError::Io {
        path: out.to_path_buf(),
        source,
    })?;

    let mut manifest = Manifest {
        evidence_version: 1,
        capcheck_version: env!("CARGO_PKG_VERSION").to_string(),
        captured_at: chrono::Utc::now(),
        files: Vec::new(),
    };

    // 1. Full report (sourced from current ctx)
    let report = crate::audit(ctx)?;
    let report_path = out.join("report.json");
    let report_text =
        serde_json::to_string_pretty(&report).map_err(|e| CapcheckError::Internal {
            detail: e.to_string(),
        })?;
    fs::write(&report_path, &report_text).map_err(|source| CapcheckError::Io {
        path: report_path.clone(),
        source,
    })?;
    add_to_manifest(&mut manifest, &report_path, "report.json")?;

    // 2. Secure Boot variable bodies (skip the 4-byte attribute prefix that
    // efivarfs prepends — Microsoft expects the raw EFI_SIGNATURE_LIST).
    let sb_dir = out.join("secure-boot");
    fs::create_dir_all(&sb_dir).map_err(|source| CapcheckError::Io {
        path: sb_dir.clone(),
        source,
    })?;
    for (var_name, file_name) in [
        ("PK-8be4df61-93ca-11d2-aa0d-00e098032b8c", "PK.esl"),
        ("KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c", "KEK.esl"),
        ("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "db.esl"),
        ("dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f", "dbx.esl"),
    ] {
        let src = ctx.path(format!("/sys/firmware/efi/efivars/{}", var_name));
        if !src.exists() {
            continue;
        }
        let bytes = fs::read(&src).map_err(|source| CapcheckError::Io {
            path: src.clone(),
            source,
        })?;
        if bytes.len() < 4 {
            continue;
        }
        let dst = sb_dir.join(file_name);
        fs::write(&dst, &bytes[4..]).map_err(|source| CapcheckError::Io {
            path: dst.clone(),
            source,
        })?;
        add_to_manifest(&mut manifest, &dst, &format!("secure-boot/{}", file_name))?;
    }

    // 3. shim/MOK variables (vendor GUID varies; match prefix)
    let shim_dir = out.join("shim");
    fs::create_dir_all(&shim_dir).map_err(|source| CapcheckError::Io {
        path: shim_dir.clone(),
        source,
    })?;
    if let Ok(rd) = fs::read_dir(ctx.path("/sys/firmware/efi/efivars")) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            for prefix in &[
                "MokListRT-",
                "MokListXRT-",
                "MokListTrustedRT-",
                "SbatLevelRT-",
            ] {
                if name.starts_with(prefix) {
                    let cleaned = prefix.trim_end_matches('-');
                    if let Ok(bytes) = fs::read(entry.path())
                        && bytes.len() >= 4
                    {
                        let dst = shim_dir.join(cleaned);
                        let _ = fs::write(&dst, &bytes[4..]);
                        let _ = add_to_manifest(&mut manifest, &dst, &format!("shim/{}", cleaned));
                    }
                }
            }
        }
    }

    // 4. TPM PCRs (the report's tpm domain already pulled them; copy
    // a flat textual listing for reviewer convenience).
    let tpm_dir = out.join("tpm");
    fs::create_dir_all(&tpm_dir).map_err(|source| CapcheckError::Io {
        path: tpm_dir.clone(),
        source,
    })?;
    if let Some(tpm_domain) = report
        .domains
        .iter()
        .find(|d| d.name == crate::DomainName::Tpm)
    {
        let mut text = String::new();
        let _ = writeln!(text, "# TPM 2.0 PCR readout (SHA-256)");
        for c in &tpm_domain.checks {
            if c.name.starts_with("tpm.pcr-") {
                let _ = writeln!(text, "{}: {}", c.name, c.human);
            }
        }
        let dst = tpm_dir.join("pcrs.txt");
        fs::write(&dst, text).map_err(|source| CapcheckError::Io {
            path: dst.clone(),
            source,
        })?;
        add_to_manifest(&mut manifest, &dst, "tpm/pcrs.txt")?;
    }

    // 5. ACPI tables (best-effort; not all kernels expose every table)
    let acpi_dir = out.join("acpi");
    fs::create_dir_all(&acpi_dir).map_err(|source| CapcheckError::Io {
        path: acpi_dir.clone(),
        source,
    })?;
    for table_name in &["FADT", "MADT", "MCFG", "DMAR", "IVRS", "TPM2"] {
        let src = ctx.path(format!("/sys/firmware/acpi/tables/{}", table_name));
        if !src.exists() {
            continue;
        }
        if let Ok(bytes) = fs::read(&src) {
            let dst = acpi_dir.join(format!("{}.bin", table_name));
            fs::write(&dst, &bytes).map_err(|source| CapcheckError::Io {
                path: dst.clone(),
                source,
            })?;
            add_to_manifest(&mut manifest, &dst, &format!("acpi/{}.bin", table_name))?;
        }
    }

    // 6. Manifest with SHA-256 of each file
    let m_path = out.join("manifest.json");
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| CapcheckError::Internal {
        detail: e.to_string(),
    })?;
    fs::write(&m_path, text).map_err(|source| CapcheckError::Io {
        path: m_path,
        source,
    })?;
    Ok(())
}

fn add_to_manifest(manifest: &mut Manifest, file_path: &Path, rel_name: &str) -> Result<()> {
    let bytes = fs::read(file_path).map_err(|source| CapcheckError::Io {
        path: file_path.to_path_buf(),
        source,
    })?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    let hash = hex::encode(hasher.finalize());
    manifest.files.push(FileEntry {
        path: rel_name.to_string(),
        size_bytes: bytes.len() as u64,
        sha256: hash,
    });
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    evidence_version: u32,
    capcheck_version: String,
    captured_at: chrono::DateTime<chrono::Utc>,
    files: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileEntry {
    path: String,
    size_bytes: u64,
    sha256: String,
}
