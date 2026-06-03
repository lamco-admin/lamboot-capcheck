# lamboot-capcheck

[![CI](https://github.com/lamco-admin/lamboot-capcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/lamco-admin/lamboot-capcheck/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Firmware/BIOS capability detection and verification tool.

`lamboot-capcheck` reads what the firmware *claims* about its capabilities
(UEFI version, Secure Boot state, TPM2 presence, ACPI tables, hypervisor
identity, ESP layout, ...), **verifies** which of those claims actually hold
up under exercise, matches the system against a curated quirks database,
and reports the result in a choice of six output formats.

Vendor-neutral; bootloader-focused; with optional LamBoot-specific add-ons
gated behind the `lamboot-integration` Cargo feature.

## Quick start

```
# Full audit, human output
$ lamboot-capcheck

# Same, machine-readable
$ lamboot-capcheck --json

# Single domain verification
$ lamboot-capcheck verify secure-boot

# Chained
$ lamboot-capcheck verify firmware-id boot-mode --json

# Help
$ lamboot-capcheck help
$ lamboot-capcheck help secure-boot
```

## Status and direction

Extracted from `lamboot-tools` into its own repository. See
[`ROADMAP.md`](ROADMAP.md) for scope, the test-hardening priority, and the
`lamboot-integration` default decision.

## Status

Phase 1 (v0.1.0) — initial implementation; 6 of 12 domains + 2 output
formats + quirks DB + baseline diff foundation.
