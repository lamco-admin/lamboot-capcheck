# lamboot-capcheck

[![CI](https://github.com/lamco-admin/lamboot-capcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/lamco-admin/lamboot-capcheck/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A vendor-neutral firmware/platform capability **auditor** for Linux hosts.

`lamboot-capcheck` probes what a machine's firmware and platform *claim* to
support, **verifies** which of those claims actually hold up, cross-references a
curated **quirks database**, and reports the result for humans or machines. It's
useful anywhere boot-readiness matters: bootloader installs, distro install
tooling, CI hardware validation, and fleet compliance.

## Install

```sh
cargo install lamboot-capcheck
```

Requires Rust 1.88+. Linux only: It reads `/sys`, `/proc`, the ESP, and (with
`--invasive`) UEFI runtime variables.

## Usage

```sh
lamboot-capcheck                      # full audit, human-readable
lamboot-capcheck --json               # machine-readable
lamboot-capcheck verify secure-boot   # a single domain
lamboot-capcheck --json verify firmware-id boot-mode   # chained; options go first
lamboot-capcheck help secure-boot     # per-domain help
lamboot-capcheck evidence-bundle --output out/   # capture a portable evidence bundle
lamboot-capcheck baseline save b.json            # record the current state
lamboot-capcheck baseline diff b.json            # report drift from it
lamboot-capcheck snapshot --bundle dir/          # copy the inputs for --offline-bundle
```

Options such as `--json` go before the commands; a token after a command is read as
part of that command.

Exit codes: `0` nothing to report, `1` error (including a usage error), `2` a check
warned, `4` a critical quirk matched, `7` an input isn't available, `8` a check
failed. The manual page (`man lamboot-capcheck`) has the full list.

A warning exits `2` by default, so a script that only cares about failures has to accept
`0` and `2`. `--exit-on-fail` doesn't change that; `--strict` makes a warning exit `8`.

Some exit codes and report values changed in 0.1.6. Scripts that test `$?` or read the
JSON should see [Behavior changes for scripts](https://github.com/lamco-admin/lamboot-capcheck/blob/main/CHANGELOG.md#behavior-changes-for-scripts).

`--timeout`, `--schema-version` and `--lamboot` are accepted and have no effect
on the output yet.

## What it audits

Twelve firmware/platform domains:

`secure-boot` · `shim-mok` · `tpm` · `acpi` · `uefi-runtime` · `boot-mode` ·
`cpu-platform` · `hypervisor` · `network-boot` · `storage-boot` · `firmware-id` ·
`dmi-quirks`

plus standalone verification checks (BLS entries, ESP free space, LVM-thin
root, MOK/db consistency, cmdline drift, NVRAM round-trip, SBAT-in-EFI), and a
curated **quirks database** (`quirks.d/`) that flags known firmware/platform
gotchas with severity, impact, and remediation.

## Output

Human, JSON, markdown, CSV, SARIF, and **JUnit XML** (for wiring boot-readiness into CI).
Reports support output **redaction** in every format, portable **evidence bundles**, and
**baseline** snapshot/diff for drift detection. `--redact` doesn't apply to
`evidence-bundle`: The bundle isn't redacted, because the evidence is meant to be
sent to a shim reviewer as it is, and its `report.json` holds the host name.

## Cargo features

| Feature | Default | Purpose |
|---|---|---|
| `smbios` | yes | Does nothing. Kept so feature lists that name it still build; DMI is read from sysfs |
| `x509` | yes | Secure Boot certificate parsing (`x509-parser`) |
| `lamboot-integration` | **no** | LamBoot-specific add-ons (derives `lamboot-install` flags from a report). Opt-in, so the default build is vendor-neutral. |
| `tpm` | no | Deep TPM 2.0 coverage via `tss-esapi` (planned, see ROADMAP) |

## Status

Early (v0.1.x), extracted from `lamboot-tools` into its own repository. See
[`ROADMAP.md`](ROADMAP.md) for the test-hardening priority, the deeper TPM work,
and the plan to re-home the quirks database as an independent data source.

## License

Licensed under either of MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0
([LICENSE-APACHE](LICENSE-APACHE)) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you shall be dual licensed as above, without any
additional terms or conditions.
