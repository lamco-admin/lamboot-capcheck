# Changelog

All notable changes to lamboot-capcheck are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Documentation links point into this repository. Help text, quirk records
  (`doc_url`), remediation actions (`open_url` actions in the report) and the
  remediation text all linked to `lamboot.dev`, which doesn't resolve. They now
  link to pages under `docs/` on GitHub (`commands.md`, `quirks.md` and
  `remediation.md`, added here), with an anchor per command, domain, quirk id and
  remediation topic. These output strings change in `--json`, SARIF and the other
  formats; the schema and every field name are unchanged. A test fails if any
  shipped text mentions `lamboot.dev` or a link has no matching heading.
- The help text, manual page and README no longer describe behavior that doesn't
  exist. `--timeout` (and `CAPCHECK_TIMEOUT_SECS`), `--schema-version` and
  `--lamboot` are still accepted and are documented as having no effect yet.
  `--offline-bundle` takes a directory, not a tarball. The README now shows the
  real syntax (`baseline save`, `baseline diff`, `evidence-bundle --output`), the
  `tpm` domain name and the real exit codes. `--lamboot` no longer prints that it
  computed a verdict it then discards.
- The unused `smbios-lib` dependency is gone. The `smbios` feature is kept as an
  empty feature so a feature list that names it still builds.

### Fixed
- Failures that exited 0 now fail. `--target-root` or `--offline-bundle` naming a
  path that isn't a directory (a typo, a plain file) audited an empty tree and
  reported a clean machine; it now exits 7, as the manual says. `check` with a name
  no check has exits 1. `report` exits with the audit's code instead of always 0.
  A report that can't be written to `--output` exits 1 instead of keeping the
  audit's code. A command line usage error exits 1 instead of 2, which means a
  check warned.
- Writing to a closed pipe is no longer a panic. `lamboot-capcheck quirks --list |
  head -c 10` exited 101 with a backtrace message because every `print!` panicked on
  `EPIPE`. Output now goes through a writer that stops quietly when the reader has
  gone away and reports any other write error with exit code 1.
- Offline mode no longer probes the machine running the tool. The
  `esp-free-space` check ran `df` on the mount point listed in the inspected
  root's `/proc/mounts`, and `lvm-thin-root` ran `lvs` on the volume named on its
  command line, so a `--target-root` or snapshot bundle reported the sizes and
  volumes of the analyzing host. Both checks now skip with a message. A volume
  name beginning with `-` is no longer passed to `lvs`, where it would have been
  read as an option.
- `evidence-bundle` collected neither the FADT nor the MADT, because it looked for
  files named `FADT` and `MADT` and the kernel names them `FACP` and `APIC`. It
  now writes `acpi/FACP.bin` and `acpi/APIC.bin`. `tpm/pcrs.txt` held the
  one-line narrative of each check instead of the PCR values, and now lists
  `PCR0` to `PCR7` as hex, or says why they could not be read. The help text no
  longer promises a kernel signing chain, which was never collected.
- A crafted EFI signature list no longer makes the `shim-mok` checks loop until
  memory runs out. A `SignatureHeaderSize` of `0xFFFFFFE4` with a
  `SignatureListSize` of zero wrapped the length check in 32-bit arithmetic, so
  the parser never advanced. Reading a variable needs firmware or root, but a
  target root or snapshot bundle someone hands you is enough. The same sums in
  the Secure Boot and MOK consistency checks no longer overflow on 32-bit builds.
- `snapshot` captured no directory contents and still exited 0. It never created
  the directory it was copying into, so the EFI variables, ACPI tables, network,
  block and TPM entries all failed to write and were left out, and a bundle
  replayed as a machine with no network devices. It now copies an explicit allow
  list. That list holds the Secure Boot, `Boot####` and shim EFI variables, the
  ACPI tables the checks parse, the named files of each network, block and TPM
  entry, and `/etc/os-release`. The Windows product key table (`MSDM`), `SLIC`
  and vendor EFI variables are never copied. The bundle directory is mode 0700,
  its files 0600, and the command warns that the bundle holds the serial number,
  UUID, host name, MAC addresses and kernel command line. A write failure, or a
  machine with nothing readable, is now an error. The help text no longer
  claims that it runs `efibootmgr` or `mokutil`.
- Redaction now covers what a real report carries. It missed compressed IPv6
  addresses (`fe80::1`), MAC addresses without separators, the host name, serial
  numbers (`serial 7XK9Q42`, `nvme-Model_SERIAL`, `wwn-0x...` and every
  serial field by name), email addresses, Windows product keys, 32-digit machine
  ids, and secrets on the kernel command line (`cryptpass=`, `password=`,
  `rd.luks.key=`) and in URLs. Host names and serials found in a dedicated field
  are also scrubbed wherever the same text recurs. Version numbers such as
  `BIOS 1.2.3.4` and the UEFI variable GUIDs are no longer mistaken for
  addresses or identifiers, and byte counts no longer count as serial numbers.
- `--redact` now applies to every output format. It took effect only for Markdown;
  the JSON, SARIF, JUnit XML, CSV and human output still carried MAC addresses,
  IP addresses and UUIDs. The report is redacted once, before a formatter sees
  it, so all formats carry the same scrubbed values. Check names, statuses,
  quirk ids and the other fields `lamboot-install` reads are left as they are.

### Security
- The lock file now pins serde_json 1.0.157 (was 1.0.154, which `cargo audit` and
  `cargo deny` flag as RUSTSEC-2026-0649, -0650 and -0659) and serde 1.0.230 (the
  1.0.229 lock entry is yanked). `cargo install --locked` and the static binaries
  lamboot-tools vendors build from this lock file.

## [0.1.5]

### Added
- A manual page, `man/lamboot-capcheck.1`, shipped in the crate. It documents every
  command and option, including `--invasive`, which writes a test UEFI variable, and the exit codes. It was
  kept in lamboot-tools before and had fallen out of date. No change in
  behaviour.

## [0.1.4]

### Changed
- Dependencies moved to their current major versions: thiserror 2, toml 1,
  sha2 0.11 and x509-parser 0.18. Distributions carry these, so the crate
  builds against their packages unpatched. No change in behaviour.

## [0.1.3]

First release on crates.io.

### Changed
- Report text, help text and quirk descriptions use plain hyphens where they
  had long dashes. JSON keys, check ids and exit codes are unchanged.
- Three quirk entries cited internal test notes as their source. They now
  say what the source is.

## [0.1.2]

### Changed
- Dropped the `anyhow` dependency. Nothing used it, and a security advisory
  against it (unsoundness in `Error::downcast_mut`) failed the dependency
  audit.

## [0.1.1]

### Fixed
- The ACPI checksum check no longer fails on every machine. It summed FACS,
  a table that has no checksum field, reported `FACS: 0x5d` as a firmware
  bug, and made the tool exit 8 on a healthy system.

## [0.1.0]

Initial standalone release, extracted from the `lamboot-tools` workspace into its
own repository.

### Added
- Firmware/platform capability auditor across many boot-relevant domains
  (Secure Boot, shim/MOK, TPM2, ACPI, UEFI runtime, boot mode, storage, CPU /
  platform, hypervisor, network boot, firmware id, DMI quirks).
- `verify/` checks (BLS, ESP free space, LVM-thin root, MOK/db consistency).
- Curated quirks database (`quirks.d/*.toml`), embedded at build time.
- Evidence bundles, baselines, snapshots, output redaction.
- Human, markdown, and JUnit-XML report formats; `--json` throughout.
- Optional `lamboot-integration` feature (derives `lamboot-install` flags from a
  report) and `smbios` / `x509` feature groups.

### Notes
- MSRV is 1.88 (the patched `time` dependency, via `x509-parser`, requires it).
- Test coverage is light for the code size; hardening is the near-term priority
  (see `ROADMAP.md`).
