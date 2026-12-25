# Commands and domains

The detail help of each command, flag and domain, as `lamboot-capcheck help NAME` prints it. A report links to the section of the check it came from.

## --lamboot

```
--lamboot
  category: LamBoot integration (Layer 2)
  summary:  Accepted for compatibility; no effect on the output yet
  syntax:   (global flag) --lamboot [subcommand...]

  examples:
    lamboot-capcheck --lamboot
    lamboot-capcheck --lamboot quirks --diff-runtime

  capability:
    root required:    false
    network required: false
    offline capable:  true
    lamboot-only:     true
    maturity:         stable

  notes:
    Accepted for compatibility. It has no effect on the output in this version: the LamBoot add-ons exist only in builds with the opt-in `lamboot-integration` feature, and even there --lamboot only prints a notice.

  see also: dmi-quirks
```

## acpi

```
acpi
  category: ACPI
  summary:  ACPI revision + table list + checksum verification + key tables parsed
  syntax:   discover|verify acpi

  examples:
    lamboot-capcheck verify acpi

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         experimental

  notes:
    Verifies the 8-bit sum-to-zero checksum on every ACPI table. Reports unsigned tables. Parses FADT, MADT, MCFG, DMAR, IVRS where present.

  see also: cpu-platform
```

## audit

```
audit
  aliases:  a, all
  category: Audit
  summary:  Run all 12 domains in discover + verify mode
  syntax:   audit [--strict] [--exit-on-fail]

  arguments:
    --strict                     Treat WARN as FAIL, so a warning exits 8 instead of 2 (only audit applies it)
    --exit-on-fail               Exit 8 if any check reports FAIL, even with a critical quirk (4). A warning still exits 2

  examples:
    lamboot-capcheck audit
    lamboot-capcheck --strict --exit-on-fail audit
    lamboot-capcheck --json --output /var/lib/lamboot/audit.json audit

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Default if no subcommand is given. Independent domains run in parallel up to --threads.
    A warning exits 2 with or without --exit-on-fail; no option makes it exit 0. Exit status: 0 nothing to report, 1 error, 2 a check warned, 4 a critical quirk matched, 7 an input isn't available, 8 a check failed.

  see also: discover, verify, report
```

## baseline

```
baseline
  category: Baseline
  summary:  Save / diff capability snapshots
  syntax:   baseline save <PATH> | baseline diff <PATH> [PATH]

  arguments:
    save <PATH>                  Capture current state to a JSON file
    diff <PATH>                  Compare current vs saved baseline
    diff <PATH> <PATH>           Compare two saved baselines
    --include-verification       Save verification results too (larger)
    --exit-on-regression         Nonzero exit only on regressions, not changes

  examples:
    lamboot-capcheck baseline save /var/lib/lamboot/baseline.json
    lamboot-capcheck baseline diff /var/lib/lamboot/baseline.json
    lamboot-capcheck baseline diff old.json new.json --exit-on-regression

  capability:
    root required:    false
    network required: false
    offline capable:  false
    maturity:         stable

  notes:
    Baseline files are schema-versioned. Diff distinguishes 'changes' (any difference) from 'regressions' (claim was previously verified, now isn't).

  see also: audit, snapshot
```

## boot-mode

```
boot-mode
  aliases:  boot
  category: Boot mode + entries
  summary:  UEFI vs BIOS + UEFI Boot#### entries + BootCurrent / BootOrder
  syntax:   discover|verify boot-mode

  examples:
    lamboot-capcheck discover boot-mode
    lamboot-capcheck check boot-mode.boot-entries

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Detects firmware mode via /sys/firmware/efi presence. Reads efivars to enumerate Boot#### entries; does NOT shell out to efibootmgr.

  see also: storage-boot
```

## cpu-platform

```
cpu-platform
  aliases:  cpu
  category: CPU + platform
  summary:  CPUID vendor/family/model + microcode revision + security features
  syntax:   discover|verify cpu-platform

  examples:
    lamboot-capcheck discover cpu-platform

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Reads /proc/cpuinfo, /sys/devices/system/cpu/. Microcode age check is data-table driven (offline; no network).

  see also: hypervisor
```

## discover

```
discover
  category: Discovery
  summary:  Discovery only (read what the firmware claims), no verification
  syntax:   discover <DOMAIN>...

  arguments:
    <DOMAIN>                     One or more domain names (see 'help')

  examples:
    lamboot-capcheck discover firmware-id
    lamboot-capcheck discover firmware-id boot-mode secure-boot

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Faster than `verify` and safer (no probe-time writes). Suitable for periodic fleet inventory.

  see also: verify, audit
```

## dmi-quirks

```
dmi-quirks
  aliases:  quirks
  category: DMI quirks
  summary:  Match the system's DMI fingerprint against the compiled-in quirks DB
  syntax:   quirks [--list | --match | --validate | --diff-runtime]

  arguments:
    --list                       Print all known quirks in the database
    --match                      Match against the running system (default if no flag)
    --validate                   Validate the quirks DB schema (CI use)
    --diff-runtime               Diff against lamboot-core firmware_quirks (needs a build with the lamboot-integration feature and --lamboot)

  examples:
    lamboot-capcheck quirks
    lamboot-capcheck quirks --list
    lamboot-capcheck quirks --validate
    lamboot-capcheck --lamboot quirks --diff-runtime

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Quirks DB is compiled into the binary at build time from quirks.d/*.toml. Plugin-supplied quirks merge into the in-binary list.

  see also: firmware-id
```

## evidence-bundle

```
evidence-bundle
  category: Snapshot
  summary:  Microsoft shim-review evidence collection
  syntax:   evidence-bundle --output <DIR>

  arguments:
    --output <DIR>               Where to assemble the evidence bundle

  examples:
    sudo lamboot-capcheck evidence-bundle --output /tmp/shim-review/

  capability:
    root required:    true
    network required: false
    offline capable:  false
    maturity:         experimental

  notes:
    Produces a curated bundle aligned with the rhboot/shim-review documented input requirements: SB cert chain, db/dbx contents, SBAT entries and MOK list state, plus the TPM PCR values and the ACPI tables the checks read. It does not collect the kernel signing chain. The bundle isn't redacted and --redact has no effect on it, because the evidence is meant to be sent to the reviewer as it is; report.json inside holds the host name, so read the bundle before sending it.

  see also: secure-boot, shim-mok
```

## firmware-id

```
firmware-id
  aliases:  fwid, system-id
  category: Firmware identity
  summary:  SMBIOS Type 0/1 identity + cross-source consistency
  syntax:   discover|verify firmware-id

  examples:
    lamboot-capcheck discover firmware-id
    lamboot-capcheck check firmware-id.smbios-consistency

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Reads /sys/firmware/dmi/tables/DMI directly + /sys/class/dmi/id/* text mirrors. Cross-source consistency probe catches kernel-vs-firmware drift.

  see also: dmi-quirks, hypervisor
```

## help

```
help
  aliases:  h
  category: Help
  summary:  Three-surface inline help: bare prints full listing; with arg, deep-dives
  syntax:   help [SUBCOMMAND_OR_DOMAIN]

  arguments:
    [NAME]                       Subcommand or domain to deep-dive on

  examples:
    lamboot-capcheck help
    lamboot-capcheck help secure-boot
    lamboot-capcheck help baseline

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Driven from the same static [CheckDoc] registry as clap's --help. No doc drift.
```

## hypervisor

```
hypervisor
  aliases:  hv
  category: Hypervisor identity
  summary:  Hypervisor identity: SMBIOS vs CPUID vs DMI three-way cross-check
  syntax:   discover|verify hypervisor

  examples:
    lamboot-capcheck verify hypervisor

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Reports inconsistencies (SMBIOS says QEMU but CPUID says VMware → suspicious).

  see also: firmware-id, cpu-platform
```

## network-boot

```
network-boot
  aliases:  netboot, pxe
  category: Network boot
  summary:  PXE/HTTP boot capability + network device list
  syntax:   discover|verify network-boot

  examples:
    lamboot-capcheck discover network-boot

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         experimental

  notes:
    Detects PXEv4/PXEv6/HTTPv4/HTTPv6 boot capability from Boot#### entries (no actual network probe).

  see also: boot-mode
```

## plugins

```
plugins
  category: Plugins
  summary:  Discover, describe, and execute plugin binaries
  syntax:   plugins [--list | --describe <NAME> | --exec <NAME>]

  arguments:
    --list                       List all discovered plugins
    --describe <NAME>            Print the plugin's capability manifest
    --exec <NAME>                Execute the plugin's run action directly

  examples:
    lamboot-capcheck plugins --list

  capability:
    root required:    false
    network required: false
    offline capable:  false
    maturity:         experimental

  notes:
    Subprocess plugin protocol: any binary on $PATH or in --plugin-dir named `lamboot-capcheck-plugin-*` is discovered + invoked via JSON in/out.
```

## report

```
report
  category: Reporting
  summary:  Convenience: equivalent to `audit --format markdown --redact`
  syntax:   report [--no-redact]

  arguments:
    --no-redact                  Include PII (serials, MACs, UUIDs)

  examples:
    lamboot-capcheck report > firmware-report.md

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Output is paste-able Markdown by default with PII redacted. Use for bug-report attachments and support tickets.

  see also: audit
```

## secure-boot

```
secure-boot
  aliases:  sb
  category: Secure Boot stack
  summary:  Secure Boot state + key hierarchy + dbx presence + cert-chain verification
  syntax:   discover|verify secure-boot

  examples:
    lamboot-capcheck verify secure-boot
    lamboot-capcheck check secure-boot.state
    lamboot-capcheck check secure-boot.cert-chain

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Reads efivars directly (SecureBoot, SetupMode, PK, KEK, db, dbx). Cert chain verification uses x509-parser to walk a sampled db cert to a known root.

  see also: shim-mok, secure-boot.cert-chain
```

## shim-mok

```
shim-mok
  aliases:  mok, sbat
  category: Secure Boot stack
  summary:  shim presence + version + SBAT entries + MOK list state
  syntax:   discover|verify shim-mok

  examples:
    lamboot-capcheck verify shim-mok
    lamboot-capcheck check shim-mok.mok-list

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Reads MokListRT/MokListX/MokListTrustedRT from efivars. Cross-checks shim version against known-bug DB (e.g. Debian #1013320 RSA-4096 freeze).

  see also: secure-boot
```

## snapshot

```
snapshot
  category: Snapshot
  summary:  Capture all read inputs to a bundle for offline replay / fixture creation
  syntax:   snapshot --bundle <DIR>

  arguments:
    --bundle <DIR>               Where to write the captured bundle tree

  examples:
    sudo lamboot-capcheck snapshot --bundle /tmp/host-capture/

  capability:
    root required:    true
    network required: false
    offline capable:  false
    maturity:         stable

  notes:
    Copies the inputs the checks read (DMI, the Secure Boot, Boot#### and shim EFI variables, the ACPI tables the checks parse, network, block and TPM entries, /proc and /etc/os-release) into a directory replayable via --offline-bundle. Nothing else is taken. The Windows product key table (MSDM) and vendor EFI variables stay out, and it does not run efibootmgr or mokutil. The bundle is mode 0700 and still holds this machine's serial number, UUID, host name, MAC addresses and kernel command line, so read it before you share it. `report` makes a redacted summary that is safe to attach.

  see also: --offline-bundle
```

## storage-boot

```
storage-boot
  aliases:  esp
  category: Storage + ESP + BLS
  summary:  Partition table type + ESP location + utilization + BLS entries + PE32+ loaders
  syntax:   discover|verify storage-boot

  examples:
    lamboot-capcheck verify storage-boot
    lamboot-capcheck check storage-boot.esp-free-space

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Verification: every *.efi on ESP is parsed as PE32+ and validated against the running CPU architecture. BLS entries parsed per BLS Type 1 spec.

  see also: boot-mode
```

## tpm

```
tpm
  aliases:  tpm2
  category: TPM
  summary:  TPM 2.0 presence + GetCapability + PCR 0-7 read (skips on systems without TPM)
  syntax:   discover|verify tpm

  examples:
    sudo lamboot-capcheck verify tpm

  capability:
    root required:    true
    network required: false
    offline capable:  true
    maturity:         experimental

  notes:
    v1.0 uses a narrow in-house TPM2 client over /dev/tpmrm0. Full ESAPI coverage (sessions, policy, NV index, TPM2_Quote) deferred to v1.1 behind the `tpm` feature flag (tss-esapi C dep).
```

## uefi-runtime

```
uefi-runtime
  aliases:  runtime
  category: Boot mode + entries
  summary:  EFI System Table revision + Runtime Services revision + variable round-trip (opt-in)
  syntax:   discover|verify uefi-runtime [--invasive]

  arguments:
    --invasive                   Allow nvram-round-trip probe (creates + deletes a test UEFI variable; requires root)

  examples:
    lamboot-capcheck discover uefi-runtime
    sudo lamboot-capcheck verify uefi-runtime --invasive

  capability:
    root required:    true
    network required: false
    offline capable:  true
    maturity:         experimental

  notes:
    NVRAM round-trip probe creates a variable in a Lamco-reserved GUID namespace, reads it back, and deletes it. Opt-in via --invasive due to writes.

  see also: secure-boot
```

## verify

```
verify
  category: Verification
  summary:  Discovery + verification probes for the listed domains
  syntax:   verify <DOMAIN>...

  arguments:
    <DOMAIN>                     One or more domain names

  examples:
    lamboot-capcheck verify secure-boot
    lamboot-capcheck --json verify firmware-id boot-mode storage-boot

  capability:
    root required:    false
    network required: false
    offline capable:  true
    maturity:         stable

  notes:
    Verification probes EXERCISE what discovery CLAIMS. The discovery-vs-reality mismatch reports as Status::Fail and exits with code 8 (EXIT_VERIFICATION_FAIL).

  see also: discover, audit
```
