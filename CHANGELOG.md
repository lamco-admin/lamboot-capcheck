# Changelog

All notable changes to lamboot-capcheck are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.8] - 2026-12-25

Documentation only: No check, exit code, option or JSON value changed.

### Fixed
- `help audit`, `--help` and `docs/commands.md` described `--strict` and `--exit-on-fail`
  in a way that read as if an audit with only warnings exits 0 without them. It exits 2,
  as the manual page and the README say. The help text now says so, says that
  `--exit-on-fail` leaves a warning at 2, and lists the exit codes. The manual page says
  that no option turns a warning into 0.

### Added
- A test that pins the exit code of a warning-only audit and of a failing audit with no
  option, `--strict`, `--exit-on-fail` and both.

## [0.1.7] - 2026-12-24

No exit code and no JSON field name or type changed. Only the text and the status
of three checks changed, as described below, and a test compares every field path
and type with the recorded report shape.

### Fixed
- `tpm.get-capability` ended in status `error` ("Permission denied (os error 13)")
  and counted in `checks_error` when an unprivileged user ran the audit, because
  `/dev/tpmrm0` is root-only. It is now a skip that says "Can't read /dev/tpmrm0
  (permission denied). Run as root to query the TPM", like the ESP and ACPI checks
  since 0.1.6, and it adds nothing to `checks_error`. `tpm.pcr-banks` and
  `tpm.pcr-read` use the same mapping, so a permission failure is a skip in all
  three and any other failure is still an error.
- `boot-mode.kernel-cmdline-drift` warned on Fedora that the next reboot would
  differ when nothing would. GRUB adds `BOOT_IMAGE=` to the live command line, and
  the entries list the same parameters in another order. The check now ignores
  `BOOT_IMAGE=` and `initrd=` and compares the parameters without regard to the
  order of different keys. The values of a repeated key keep their order, since the
  last `console=` is the primary one. A missing or added parameter, a changed value
  and a repeated key with other values still warn. A Fedora guest that matches now
  passes. One that carries `systemd.machine_id=` in the live line but not in
  `/etc/kernel/cmdline`, or an entry that starts with the `$tuned_params` variable,
  still warns, because those do differ from the live line.
- The text of `secure-boot.state` for a disabled Secure Boot in setup mode was only
  "Secure Boot is DISABLED." It now reads "Secure Boot is DISABLED and the platform
  is in setup mode (no Platform Key is enrolled)." The text for an enabled Secure
  Boot in setup mode uses the same wording. The fields `secure_boot` and
  `setup_mode` are unchanged.

### Added
- Four scrubbed snapshots of lab guests (Debian with Secure Boot and a TPM, Fedora
  in setup mode, a BIOS guest and a Fedora guest with two shims) under
  `tests/fixtures/guests/`, and tests that replay them and check `BootCurrent`, the
  shim versions, setup mode, BIOS detection and the command-line drift result. The
  README there says what was scrubbed and how to make another. The fixtures aren't
  part of the published crate.

### Changed
- The `include` list in `Cargo.toml` names the root files (`README.md`,
  `ROADMAP.md`, `CHANGELOG.md` and the two licenses) with a leading slash. Without
  it, the pattern matched at any depth and put `tests/fixtures/guests/README.md` in
  the package. The package is the same 66 files as 0.1.6.

## [0.1.6] - 2026-12-24

### Behavior changes for scripts

A script that tests `$?`, reads `summary.exit_code`, or matches on a value in the
JSON report sees these differences from 0.1.5. No JSON field was added, removed or
renamed, and no field changed type; a test compares every field path and type with
the 0.1.5 shape.

Exit codes:

| Situation | 0.1.5 | 0.1.6 |
|---|---|---|
| A usage error (an unknown option, a bad `--format`) | 2 | 1 |
| `--target-root` or `--offline-bundle` naming a path that isn't a directory | 0 | 7 |
| `check` with a name no check has | 0 | 1 |
| `report` | 0 | the audit's code |
| `--output` naming a path that can't be written | the audit's code | 1 |
| `quirks --list \| head` and other closed pipes | 101 | 0 |
| `baseline diff` of baselines with different schema versions | 0 | 7 |
| `--strict` on an audit where checks only warned | 2 | 8 |

`2` now means only that a check warned. `summary.exit_code` in the JSON report is
now the code the process returns in every mode, including `--strict` and
`--exit-on-fail`; before, it stayed at the audit's own code. `lamboot-install`
reads that field.

Documentation URLs in the JSON report and the help text now point into this
repository, under `https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/`:

| Where | 0.1.5 | 0.1.6 |
|---|---|---|
| `quirks_matched[].doc_url` (9 quirk records) | `https://lamboot.dev/quirks/<id>` | `quirks.md#<id>` |
| `checks[].actions[].url` for ACPI checksums | `https://lamboot.dev/capcheck/acpi-checksums` and `.../acpi-checksums#facs` | `remediation.md#acpi-checksums` and `#acpi-checksums-facs` |
| `checks[].actions[].url` for microcode age and SBAT | `https://lamboot.dev/capcheck/microcode-age` and `.../sbat-in-efi-binaries` | `remediation.md#microcode-age` and `#sbat-in-efi-binaries` |
| `checks[].remediation` and a quirk's `manual_mitigation` | `https://lamboot.dev/docs/lvm-thin-migration` | `remediation.md#lvm-thin-migration` |
| `help` output | `https://lamboot.dev/tools/capcheck/<command or domain>` | `commands.md#<command or domain>` |

`--redact` now applies to every output format (it took effect only for Markdown).

Values that were wrong in 0.1.5 and are now right. The field names and types are the
same; only the values differ.

| Field | 0.1.5 | 0.1.6 |
|---|---|---|
| `boot-mode.boot-current` `boot_current_hex` | `0100` for entry 1 (the raw little-endian bytes) | `0001`, as `efibootmgr` prints it |
| `boot-mode.boot-current` `boot_order_hex` | `010008000200` | `0001,0008,0002` |
| `network-boot.capability` counts | `PXEv4=0 PXEv6=0 HTTPv4=0 HTTPv6=0` on every machine | the number of such entries in the firmware's `Boot####` variables |
| `network-boot.capability` `mac_correlations` | always empty | the entries tied to each interface by MAC address |
| `shim-mok.shim-version` `shims[][1]` | `1` (the SBAT generation) | the version in the binary, for example `15.8`, or `unknown` |
| `shim-mok.shim-version` `shims[][0]` | one path per fixed distribution directory | the paths of one distinct binary, joined with `, ` |
| `shim-mok.shim-version` status | pass | info for a shim in the 15.4 to 15.7 range of the shim quirk |
| `quirks_matched` | the shim 15.4 to 15.7 quirk never matched | it matches a shim in that range |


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
- The README's chained example `verify firmware-id boot-mode --json` was rejected,
  because options go before the commands. It, the audit examples in `help audit`
  and `docs/commands.md` now show the real order, and a test runs every example
  command in the README, the docs and the inline help through the parser.
- `secure-boot --strict` no longer claims to fail on a dbx older than 30 days, and
  the domain summary no longer promises dbx coverage. No code did either; the
  option applies to the whole command.
- The manual page lists the exit codes the tool returns: Exit 3 (TPM checks not
  applicable) and the probe timeout under exit 1 are gone, because nothing returns
  either, and exit 7 names the real case, baselines with different schema
  versions. `--strict` applies to `audit` only, and the manual page, the help for
  `verify`, `--strict` itself and `docs/commands.md` now say so. The behavior is
  unchanged.
- `help` answers for commands and domains. The help text, manual page and docs no
  longer say it also describes named checks.
- `--redact` doesn't apply to `evidence-bundle`, which copies its evidence as it is
  for the shim reviewer, and `report.json` inside holds the host name. The
  `--redact` help, the `evidence-bundle` help, the manual page, the docs and the
  README now say so. The behavior is unchanged.
- The unused `smbios-lib` dependency is gone. The `smbios` feature is kept as an
  empty feature so a feature list that names it still builds.

### Fixed
- `boot-mode.boot-current` printed the raw bytes of the little-endian entry numbers,
  so entry 1 showed as `0100`, where `efibootmgr` says `0001`. `BootCurrent` and
  `BootOrder` are now decoded and printed as four hex digits per entry, comma
  separated.
- `network-boot.capability` reported no PXE or HTTP boot entry on any machine. It
  searched the bytes of each `Boot####` variable for ASCII text, but the
  description is UTF-16LE. Each variable is now parsed as an EFI_LOAD_OPTION with
  bounds checks, the description is decoded and matched without regard to case,
  and the IPv4, IPv6, URI and MAC device path nodes are read.
- `shim-mok.shim-version` reported version `1`, the SBAT generation of the shim
  line, and its comparison against 15.4-7 could never match. The version now comes
  from the `$Version` marker in the binary. Every vendor directory under `EFI/` is
  scanned, a loader in `EFI/BOOT` counts when its content is a shim, and
  byte-identical copies are listed once with all their paths. A binary carries the
  upstream version and not the distribution's package revision, so a shim in the
  affected range reports info and says it can't tell whether that build has the
  bug. The shim quirk's version match, which also never fired, uses the same
  scanner.
- `summary.exit_code` stayed at the audit's own code under `--strict` and
  `--exit-on-fail`. It is now the process's exit code, and `--strict` makes a
  warning exit 8 as the help says.
- `baseline diff` of baselines with different schema versions exits 7, as the manual
  says, instead of 0.
- A run without root said "No ESP candidate found", "No shimx64.efi found", "No EFI
  binaries found on the ESP" and "0 ACPI tables passed checksum" for paths it
  wasn't allowed to read. The checks now say "permission denied" and advise
  running as root. Their status is still skip.
- Replaying a snapshot bundle always warned "DMI source asymmetry", because a
  bundle holds the sysfs DMI files and never the raw table. The check now skips
  for an offline bundle or target root.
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
