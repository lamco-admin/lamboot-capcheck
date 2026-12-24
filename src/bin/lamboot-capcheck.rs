//! `lamboot-capcheck` binary.
//!
//! Thin CLI wrapper: parse arguments via clap, dispatch chained subcommands,
//! render output, exit with the canonical exit code.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use lamboot_capcheck::{
    Context,
    cli::{Cli, Command, OutputFormat, PluginsAction, QuirksAction, parse_commands},
};

/// Write to stdout without panicking when the reader has gone away.
/// `quirks --list | head` closes the pipe early, which is not an error.
fn write_stdout(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_fmt(args).and_then(|()| stdout.flush()) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("lamboot-capcheck: write to stdout: {}", e);
            std::process::exit(1);
        }
        std::process::exit(0);
    }
}

macro_rules! out {
    ($($arg:tt)*) => { write_stdout(format_args!($($arg)*)) };
}

macro_rules! outln {
    ($($arg:tt)*) => { write_stdout(format_args!("{}\n", format_args!($($arg)*))) };
}

fn main() -> ExitCode {
    // clap's own exit code for a usage error is 2, which this tool uses for
    // "a check warned". A usage error is an error, so exit 1.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let code = u8::from(e.use_stderr());
            let _ = e.print();
            return ExitCode::from(code);
        }
    };

    // Layered config: defaults < /etc < XDG < env < CLI
    let cfg = lamboot_capcheck::config::Config::load_layered();

    let level = match cli.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let level = if cli.quiet { "warn" } else { level };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .try_init();

    // Early-exit special flags
    if cli.protocol_version {
        outln!("{}", lamboot_capcheck::report::CURRENT_SCHEMA_VERSION);
        return ExitCode::SUCCESS;
    }
    if cli.capabilities {
        let v = serde_json::json!({
            "tool": "lamboot-capcheck",
            "version": env!("CARGO_PKG_VERSION"),
            "schema_version": lamboot_capcheck::report::CURRENT_SCHEMA_VERSION,
            "checks": lamboot_capcheck::help::all_check_names(),
            "domains": lamboot_capcheck::help::all_domain_names(),
            "formats": ["human", "json", "junit-xml", "markdown", "csv", "sarif"],
            "quirks_count": lamboot_capcheck::quirks::quirks_db().len(),
        });
        outln!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    if cli.schema_dump {
        let schema = build_json_schema();
        outln!(
            "{}",
            serde_json::to_string_pretty(&schema).unwrap_or_default()
        );
        return ExitCode::SUCCESS;
    }

    // Build the context
    let mut ctx = if let Some(b) = cli.offline_bundle.as_ref().or(cfg.offline_bundle.as_ref()) {
        match Context::from_offline_bundle(b) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("lamboot-capcheck: {}", e);
                return ExitCode::from(7);
            }
        }
    } else if let Some(r) = cli.target_root.as_ref().or(cfg.target_root.as_ref()) {
        match Context::from_target_root(r) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("lamboot-capcheck: {}", e);
                return ExitCode::from(7);
            }
        }
    } else {
        match Context::from_running_system() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("lamboot-capcheck: {}", e);
                return ExitCode::from(1);
            }
        }
    };
    ctx.invasive = cli.invasive;
    ctx.timeout = std::time::Duration::from_secs(cli.timeout);

    let effective_format = if cli.json {
        OutputFormat::Json
    } else if cli.format != OutputFormat::Human {
        cli.format
    } else if let Some(s) = cfg.format.as_deref() {
        match s {
            "json" => OutputFormat::Json,
            "junit-xml" => OutputFormat::JunitXml,
            "markdown" => OutputFormat::Markdown,
            "csv" => OutputFormat::Csv,
            "sarif" => OutputFormat::Sarif,
            _ => OutputFormat::Human,
        }
    } else {
        OutputFormat::Human
    };
    let ansi = !cli.no_color
        && cfg.no_color != Some(true)
        && std::env::var("NO_COLOR").is_err()
        && std::io::stdout().is_terminal();

    // Tri-state redaction:
    //   None  → use format default (markdown: ON, others: OFF)
    //   Some(true)  → force ON
    //   Some(false) → force OFF (--no-redact wins)
    let redact_pref: Option<bool> = if cli.no_redact {
        Some(false)
    } else if cli.redact || cfg.redact == Some(true) {
        Some(true)
    } else {
        None
    };
    let strict = cli.strict || cfg.strict == Some(true);
    let exit_on_fail = cli.exit_on_fail || cfg.exit_on_fail == Some(true);
    let threads = cli
        .threads
        .or(cfg.threads)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(8)));

    let commands = if cli.tokens.is_empty() {
        vec![Command::Audit]
    } else {
        match parse_commands(&cli.tokens) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("lamboot-capcheck: {}", e);
                return ExitCode::from(1);
            }
        }
    };

    let mut last_report: Option<lamboot_capcheck::CapcheckReport> = None;
    let mut effective_exit: i32 = 0;
    let mut output_failed = false;

    for cmd in commands {
        match cmd {
            Command::Audit => match lamboot_capcheck::audit_parallel(&ctx, threads) {
                Ok(r) => {
                    let mut r = apply_strict_and_lamboot(r, strict, cli.lamboot, &ctx);
                    effective_exit = settle_exit(&mut r, exit_on_fail);
                    output_failed |=
                        !emit_report(&r, effective_format, ansi, redact_pref, &cli.output);
                    last_report = Some(r);
                }
                Err(e) => {
                    eprintln!("lamboot-capcheck: {}", e);
                    return ExitCode::from(e.exit_code() as u8);
                }
            },
            Command::Discover { domains } => {
                match lamboot_capcheck::discover_only(&ctx, &domains) {
                    Ok(mut r) => {
                        effective_exit = settle_exit(&mut r, exit_on_fail);
                        output_failed |=
                            !emit_report(&r, effective_format, ansi, redact_pref, &cli.output);
                        last_report = Some(r);
                    }
                    Err(e) => {
                        eprintln!("lamboot-capcheck: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                }
            }
            Command::Verify { domains } => match lamboot_capcheck::verify_only(&ctx, &domains) {
                Ok(mut r) => {
                    effective_exit = settle_exit(&mut r, exit_on_fail);
                    output_failed |=
                        !emit_report(&r, effective_format, ansi, redact_pref, &cli.output);
                    last_report = Some(r);
                }
                Err(e) => {
                    eprintln!("lamboot-capcheck: {}", e);
                    return ExitCode::from(e.exit_code() as u8);
                }
            },
            Command::Check { check_name } => {
                // Per-check granularity: parse <domain>.<check>, run the
                // domain in verify mode, then filter results to the matching check.
                let Some((dom_str, _)) = check_name.split_once('.') else {
                    eprintln!(
                        "lamboot-capcheck: `check` expects domain.check (e.g. secure-boot.cert-chain)"
                    );
                    effective_exit = 1;
                    continue;
                };
                let Some(domain) = lamboot_capcheck::DomainName::from_cli_name(dom_str) else {
                    eprintln!("lamboot-capcheck: unknown domain `{}`", dom_str);
                    effective_exit = 1;
                    continue;
                };
                match lamboot_capcheck::verify_only(&ctx, &[domain]) {
                    Ok(mut r) => {
                        for d in &mut r.domains {
                            d.checks.retain(|c| c.name == check_name);
                        }
                        if r.domains.iter().all(|d| d.checks.is_empty()) {
                            eprintln!(
                                "lamboot-capcheck: `{}` is not a check in the {} domain",
                                check_name, dom_str
                            );
                            effective_exit = 1;
                            continue;
                        }
                        r.summary = lamboot_capcheck::report::ReportSummary::from_results(
                            &r.domains,
                            &r.quirks_matched,
                        );
                        effective_exit = r.summary.exit_code;
                        output_failed |=
                            !emit_report(&r, effective_format, ansi, redact_pref, &cli.output);
                        last_report = Some(r);
                    }
                    Err(e) => {
                        eprintln!("lamboot-capcheck: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                }
            }
            Command::Help { topic } => {
                if let Some(t) = topic {
                    if let Some(text) = lamboot_capcheck::help::detail_help(&t) {
                        out!("{}", text)
                    } else {
                        eprintln!(
                            "lamboot-capcheck: no help entry for `{}` - try `lamboot-capcheck help`",
                            t
                        );
                        return ExitCode::from(1);
                    }
                } else {
                    out!("{}", lamboot_capcheck::help::full_help());
                }
            }
            Command::Quirks(action) => match action {
                QuirksAction::Match => match lamboot_capcheck::verify_only(
                    &ctx,
                    &[lamboot_capcheck::DomainName::DmiQuirks],
                ) {
                    Ok(r) => {
                        effective_exit = r.summary.exit_code;
                        output_failed |=
                            !emit_report(&r, effective_format, ansi, redact_pref, &cli.output);
                        last_report = Some(r);
                    }
                    Err(e) => {
                        eprintln!("lamboot-capcheck: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                },
                QuirksAction::List => {
                    let db = lamboot_capcheck::quirks::quirks_db();
                    outln!("{} quirk(s) in compiled-in database:", db.len());
                    for q in db.all() {
                        outln!("\n  {}", q.id);
                        outln!("    severity: {}", q.severity);
                        outln!("    title:    {}", q.summary.title);
                        outln!("    one-line: {}", q.summary.one_line);
                    }
                }
                QuirksAction::Validate => {
                    let db = lamboot_capcheck::quirks::quirks_db();
                    match db.validate() {
                        Ok(()) => outln!("OK: {} quirks validated", db.len()),
                        Err(e) => {
                            eprintln!("validation FAILED: {}", e);
                            return ExitCode::from(1);
                        }
                    }
                }
                QuirksAction::DiffRuntime => {
                    #[cfg(feature = "lamboot-integration")]
                    if cli.lamboot || cfg.lamboot == Some(true) {
                        let diff =
                            lamboot_capcheck::lamboot::quirks_mirror::diff_against_core(&ctx);
                        outln!(
                            "{}",
                            serde_json::to_string_pretty(&diff).unwrap_or_default()
                        );
                    } else {
                        eprintln!("quirks --diff-runtime requires --lamboot (Layer 2 integration)");
                        effective_exit = 1;
                    }
                    #[cfg(not(feature = "lamboot-integration"))]
                    {
                        eprintln!(
                            "quirks --diff-runtime requires the `lamboot-integration` feature"
                        );
                        effective_exit = 1;
                    }
                }
            },
            Command::BaselineSave { path, .. } => {
                let r = match report_so_far_or_fresh_audit(&last_report, &ctx) {
                    Ok(report) => report,
                    Err(e) => {
                        eprintln!("audit: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                };
                if let Err(e) = lamboot_capcheck::baseline::save(&r, &path) {
                    eprintln!("baseline save: {}", e);
                    return ExitCode::from(e.exit_code() as u8);
                }
                eprintln!("baseline saved to {}", path.display());
            }
            Command::BaselineDiff {
                path,
                exit_on_regression,
            } => {
                let baseline = match lamboot_capcheck::baseline::load(&path) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("baseline load: {}", e);
                        return ExitCode::from(1);
                    }
                };
                let current = match report_so_far_or_fresh_audit(&last_report, &ctx) {
                    Ok(report) => report,
                    Err(e) => {
                        eprintln!("audit: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                };
                let diff = lamboot_capcheck::baseline::diff(&baseline, &current);
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&diff).unwrap_or_default()
                );
                effective_exit = baseline_diff_exit(&diff, exit_on_regression, effective_exit);
            }
            Command::BaselineDiffPair {
                a,
                b,
                exit_on_regression,
            } => {
                let a_r = match lamboot_capcheck::baseline::load(&a) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("baseline load {}: {}", a.display(), e);
                        return ExitCode::from(1);
                    }
                };
                let b_r = match lamboot_capcheck::baseline::load(&b) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("baseline load {}: {}", b.display(), e);
                        return ExitCode::from(1);
                    }
                };
                let diff = lamboot_capcheck::baseline::diff(&a_r, &b_r);
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&diff).unwrap_or_default()
                );
                effective_exit = baseline_diff_exit(&diff, exit_on_regression, effective_exit);
            }
            Command::Snapshot { bundle } => {
                if let Err(e) = lamboot_capcheck::snapshot::capture(&ctx, &bundle) {
                    eprintln!("snapshot capture: {}", e);
                    return ExitCode::from(e.exit_code() as u8);
                }
                eprintln!("snapshot bundle written to {}", bundle.display());
                eprintln!(
                    "warning: the bundle holds this machine's serial number, UUID, host name, MAC \
                     addresses and kernel command line (which can contain secrets). It is mode \
                     0700. Read it before sharing it; `lamboot-capcheck report` is the redacted \
                     summary meant for bug reports."
                );
            }
            Command::EvidenceBundle { output } => {
                if let Err(e) = lamboot_capcheck::evidence_bundle::build(&ctx, &output) {
                    eprintln!("evidence-bundle build: {}", e);
                    return ExitCode::from(e.exit_code() as u8);
                }
                eprintln!("evidence bundle written to {}", output.display());
            }
            Command::Output { format, path } => {
                if let Some(r) = &last_report {
                    let opts = lamboot_capcheck::output::FormatterOptions {
                        ansi,
                        redact: resolve_redact(redact_pref, format),
                    };
                    let f = lamboot_capcheck::output::pick_with(format, opts);
                    match f.format(r) {
                        Ok(text) => output_failed |= !write_or_print(&text, &path),
                        Err(e) => {
                            eprintln!("output: {}", e);
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    eprintln!("output: no prior report in this chain");
                }
            }
            Command::Report { no_redact } => {
                let mut report = match report_so_far_or_fresh_audit(&last_report, &ctx) {
                    Ok(report) => report,
                    Err(e) => {
                        eprintln!("audit: {}", e);
                        return ExitCode::from(e.exit_code() as u8);
                    }
                };
                effective_exit = settle_exit(&mut report, exit_on_fail);
                let opts = lamboot_capcheck::output::FormatterOptions {
                    ansi: false,
                    redact: !no_redact, // markdown redact ON by default
                };
                let f = lamboot_capcheck::output::pick_with(OutputFormat::Markdown, opts);
                match f.format(&report) {
                    Ok(text) => output_failed |= !write_or_print(&text, &cli.output),
                    Err(e) => {
                        eprintln!("report: {}", e);
                        return ExitCode::from(1);
                    }
                }
                last_report = Some(report);
            }
            Command::Plugins(action) => {
                let dirs = if cli.no_plugins || cfg.no_plugins == Some(true) {
                    Vec::new()
                } else {
                    let mut d = lamboot_capcheck::plugins::default_plugin_dirs();
                    d.extend(cli.plugin_dir.iter().cloned());
                    d.extend(cfg.plugin_dirs.iter().cloned());
                    d
                };
                let (plugins, errors) = lamboot_capcheck::plugins::discover(&dirs);
                match action {
                    PluginsAction::List => {
                        outln!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "plugins": plugins.iter().map(|p| serde_json::json!({
                                    "name": p.manifest.name,
                                    "version": p.manifest.version,
                                    "summary": p.manifest.summary,
                                    "path": p.path.display().to_string(),
                                })).collect::<Vec<_>>(),
                                "errors": errors,
                            }))
                            .unwrap_or_default()
                        );
                    }
                    PluginsAction::Describe { name } => {
                        if let Some(p) = plugins.iter().find(|p| p.manifest.name == name) {
                            outln!(
                                "{}",
                                serde_json::to_string_pretty(&p.manifest).unwrap_or_default()
                            );
                        } else {
                            eprintln!("plugins: no plugin named `{}` found", name);
                            effective_exit = 1;
                        }
                    }
                    PluginsAction::Exec { name } => {
                        if let Some(p) = plugins.iter().find(|p| p.manifest.name == name) {
                            let stdin = serde_json::json!({
                                "context": {
                                    "target_root": ctx.target_root.display().to_string(),
                                    "mode": format!("{:?}", ctx.mode),
                                }
                            });
                            match lamboot_capcheck::plugins::execute(&p.path, &stdin.to_string()) {
                                Ok(v) => outln!(
                                    "{}",
                                    serde_json::to_string_pretty(&v).unwrap_or_default()
                                ),
                                Err(e) => {
                                    eprintln!("plugins exec: {}", e);
                                    effective_exit = 1;
                                }
                            }
                        } else {
                            eprintln!("plugins: no plugin named `{}` found", name);
                            effective_exit = 1;
                        }
                    }
                }
            }
        }
    }

    // A report that could not be written is lost, whatever the audit found.
    ExitCode::from(if output_failed { 1 } else { effective_exit } as u8)
}

/// The report an earlier command in the chain produced, or a fresh audit when
/// there is none.
fn report_so_far_or_fresh_audit(
    last_report: &Option<lamboot_capcheck::CapcheckReport>,
    ctx: &lamboot_capcheck::Context,
) -> lamboot_capcheck::Result<lamboot_capcheck::CapcheckReport> {
    match last_report {
        Some(report) => Ok(report.clone()),
        None => lamboot_capcheck::audit(ctx),
    }
}

/// A baseline of a schema this build doesn't read can't be compared, whatever
/// the diff of the fields it does share says; that is exit 7 like any other
/// input the tool can't use. A regression is exit 8 only when asked for.
fn baseline_diff_exit(
    diff: &lamboot_capcheck::baseline::DiffReport,
    exit_on_regression: bool,
    current: i32,
) -> i32 {
    if !diff.schema_check.compatible {
        eprintln!(
            "lamboot-capcheck: the baselines have different schema versions ({} and {}); \
             the diff is not meaningful",
            diff.schema_check.a_schema, diff.schema_check.b_schema
        );
        return 7;
    }
    let regressed = matches!(
        diff.overall,
        lamboot_capcheck::baseline::DiffVerdict::Regressed
            | lamboot_capcheck::baseline::DiffVerdict::Mixed
    );
    if exit_on_regression && regressed {
        return 8;
    }
    current
}

/// The process exit code for a report, written back into the report so the
/// JSON's `summary.exit_code` (which the installer reads) is the code the
/// process returns.
fn settle_exit(r: &mut lamboot_capcheck::CapcheckReport, exit_on_fail: bool) -> i32 {
    let code = pick_exit(r.summary.exit_code, exit_on_fail, r);
    r.summary.exit_code = code;
    code
}

fn pick_exit(summary_exit: i32, exit_on_fail: bool, r: &lamboot_capcheck::CapcheckReport) -> i32 {
    if exit_on_fail
        && r.domains.iter().any(|d| {
            d.checks
                .iter()
                .any(|c| c.status == lamboot_capcheck::Status::Fail)
        })
    {
        return 8.max(summary_exit);
    }
    summary_exit
}

#[cfg(feature = "lamboot-integration")]
fn apply_strict_and_lamboot(
    mut r: lamboot_capcheck::CapcheckReport,
    strict: bool,
    lamboot: bool,
    ctx: &Context,
) -> lamboot_capcheck::CapcheckReport {
    if strict {
        promote_warnings_to_failures(&mut r);
    }
    if lamboot {
        let _ = lamboot_capcheck::lamboot::assess(ctx, &r);
        // Verdict is embedded in the report by future schema v2; for now,
        // emit it to stderr at info-level.
        eprintln!("--lamboot: the LamBoot verdict is not part of the output in this version");
    }
    r
}

#[cfg(not(feature = "lamboot-integration"))]
fn apply_strict_and_lamboot(
    mut r: lamboot_capcheck::CapcheckReport,
    strict: bool,
    _lamboot: bool,
    _ctx: &Context,
) -> lamboot_capcheck::CapcheckReport {
    if strict {
        promote_warnings_to_failures(&mut r);
    }
    r
}

fn promote_warnings_to_failures(r: &mut lamboot_capcheck::CapcheckReport) {
    for d in &mut r.domains {
        for c in &mut d.checks {
            if c.status == lamboot_capcheck::Status::Warn {
                c.status = lamboot_capcheck::Status::Fail;
            }
        }
        // The summary's exit code comes from the domain statuses, so they have
        // to follow their checks.
        d.status = lamboot_capcheck::Status::worst_of(d.checks.iter().map(|c| c.status));
    }
    r.summary =
        lamboot_capcheck::report::ReportSummary::from_results(&r.domains, &r.quirks_matched);
}

fn build_json_schema() -> serde_json::Value {
    serde_json::json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "lamboot-capcheck CapcheckReport schema v1",
        "type": "object",
        "required": ["schema_version", "capcheck_version", "generated_at", "system", "domains", "summary"],
        "properties": {
            "schema_version": { "type": "integer", "const": 1 },
            "capcheck_version": { "type": "string" },
            "lamboot_tools_umbrella_version": { "type": "string" },
            "generated_at": { "type": "string", "format": "date-time" },
            "system": {
                "type": "object",
                "properties": {
                    "manufacturer": { "type": ["string", "null"] },
                    "product": { "type": ["string", "null"] },
                    "bios_vendor": { "type": ["string", "null"] },
                    "bios_version": { "type": ["string", "null"] },
                    "boot_mode": { "type": "string", "enum": ["uefi", "bios", "unknown"] },
                    "hypervisor": { "type": ["string", "null"] },
                    "kernel_release": { "type": ["string", "null"] },
                    "hostname": { "type": ["string", "null"] },
                    "host_uuid": { "type": ["string", "null"] },
                    "bios_date": { "type": ["string", "null"] }
                }
            },
            "domains": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["name", "status", "checks"],
                    "properties": {
                        "name": { "type": "string" },
                        "status": { "type": "string", "enum": ["pass", "warn", "fail", "info", "skip", "error"] },
                        "checks": { "type": "array" }
                    }
                }
            },
            "quirks_matched": { "type": "array" },
            "summary": {
                "type": "object",
                "properties": {
                    "exit_code": { "type": "integer" }
                }
            },
            "command": { "type": ["string", "null"] }
        }
    })
}

fn emit_report(
    report: &lamboot_capcheck::CapcheckReport,
    format: OutputFormat,
    ansi: bool,
    redact_pref: Option<bool>,
    output: &Option<PathBuf>,
) -> bool {
    let opts = lamboot_capcheck::output::FormatterOptions {
        ansi,
        redact: resolve_redact(redact_pref, format),
    };
    let f = lamboot_capcheck::output::pick_with(format, opts);
    match f.format(report) {
        Ok(text) => write_or_print(&text, output),
        Err(e) => {
            eprintln!("lamboot-capcheck: format error: {}", e);
            false
        }
    }
}

fn resolve_redact(pref: Option<bool>, format: OutputFormat) -> bool {
    match pref {
        Some(v) => v,
        None => lamboot_capcheck::output::format_default_redact(format),
    }
}

fn write_or_print(text: &str, output: &Option<PathBuf>) -> bool {
    if let Some(p) = output {
        if let Err(e) = std::fs::write(p, text) {
            eprintln!("lamboot-capcheck: write {}: {}", p.display(), e);
            return false;
        }
    } else {
        out!("{}", text);
    }
    true
}
