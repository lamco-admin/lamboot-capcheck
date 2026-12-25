//! CLI surface - clap derive + chained-command parser.
//!
//! The top-level `Cli` carries global options (verbosity, output format,
//! offline-bundle path, etc.); the positional tokens parse into a
//! `Vec<Command>` via `parse_commands(tokens)`. main.rs dispatches each
//! command sequentially against a shared state.

use std::path::PathBuf;

use clap::Parser;

use crate::report::DomainName;

#[derive(Parser, Debug)]
#[command(
    name = "lamboot-capcheck",
    version,
    about = "Firmware/BIOS capability detection + verification tool.",
    long_about = "Discovers what the firmware claims; verifies what holds up; matches against a curated quirks DB. Bootloader-focused, vendor-neutral, with optional LamBoot add-ons.\n\nRun `lamboot-capcheck help` for the inline registry, or `lamboot-capcheck help <name>` to deep-dive any subcommand or domain.",
    after_help = crate::help::after_help_text(),
)]
pub struct Cli {
    /// Verbose output (repeatable: -vv for trace)
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Suppress info-level output
    #[arg(short, long)]
    pub quiet: bool,

    /// Disable ANSI color (also honored: NO_COLOR env)
    #[arg(long)]
    pub no_color: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    /// Shorthand for --format json
    #[arg(long, conflicts_with = "format")]
    pub json: bool,

    /// Write output to PATH instead of stdout
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Read inputs from a bundle directory made by `snapshot` instead of /sys
    #[arg(long)]
    pub offline_bundle: Option<PathBuf>,

    /// Treat <PATH> as the filesystem root (default: /)
    #[arg(long)]
    pub target_root: Option<PathBuf>,

    /// Accepted for compatibility. It has no effect on the output in this version
    #[arg(long)]
    pub lamboot: bool,

    /// Redact identifiers in every output format (serial numbers, host name, MAC and IP
    /// addresses, UUIDs, command line secrets); the default for markdown. It doesn't apply
    /// to evidence-bundle, which isn't redacted
    #[arg(long)]
    pub redact: bool,

    /// Force PII inclusion (default for --json)
    #[arg(long, conflicts_with = "redact")]
    pub no_redact: bool,

    /// Accepted for compatibility. Only schema version 1 exists, and the output is
    /// always version 1
    #[arg(long)]
    pub schema_version: Option<u32>,

    /// Additional plugin search directory (repeatable)
    #[arg(long)]
    pub plugin_dir: Vec<PathBuf>,

    /// Skip plugin discovery entirely
    #[arg(long)]
    pub no_plugins: bool,

    /// Exit 8 if any check reports FAIL. A warning still exits 2
    #[arg(long)]
    pub exit_on_fail: bool,

    /// Treat WARN as FAIL, so a warning exits 8 instead of 2 (the audit command only)
    #[arg(long)]
    pub strict: bool,

    /// Accepted for compatibility. Checks aren't given a time limit yet, so the value
    /// (also settable with CAPCHECK_TIMEOUT_SECS) isn't enforced
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,

    /// Parallelism for independent domains (default: number of cores, max 8)
    #[arg(long)]
    pub threads: Option<usize>,

    /// Print JSON schema for the current output format version and exit
    #[arg(long)]
    pub schema_dump: bool,

    /// Print machine-parseable capability manifest of this capcheck binary
    #[arg(long)]
    pub capabilities: bool,

    /// Print integer JSON output schema version
    #[arg(long)]
    pub protocol_version: bool,

    /// Allow nvram-round-trip probe (creates + deletes a test UEFI variable)
    #[arg(long)]
    pub invasive: bool,

    /// Positional tokens - parsed by `parse_commands` into a Vec<Command>.
    #[arg(trailing_var_arg = true)]
    pub tokens: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum OutputFormat {
    Human,
    Json,
    JunitXml,
    Markdown,
    Csv,
    Sarif,
}

/// A single chained subcommand. main.rs dispatches each in order.
#[derive(Debug, Clone)]
pub enum Command {
    /// Run all domains in discover + verify mode (the default).
    Audit,
    /// Discovery only across listed domains.
    Discover { domains: Vec<DomainName> },
    /// Discovery + verification across listed domains.
    Verify { domains: Vec<DomainName> },
    /// Single named check within a domain (e.g. "secure-boot.cert-chain").
    Check { check_name: String },
    /// Quirks DB operations.
    Quirks(QuirksAction),
    /// Save current snapshot.
    BaselineSave {
        path: PathBuf,
        include_verification: bool,
    },
    /// Diff current against saved.
    BaselineDiff {
        path: PathBuf,
        exit_on_regression: bool,
    },
    /// Diff two saved.
    BaselineDiffPair {
        a: PathBuf,
        b: PathBuf,
        exit_on_regression: bool,
    },
    /// Capture inputs to a bundle directory.
    Snapshot { bundle: PathBuf },
    /// Microsoft shim-review evidence bundle.
    EvidenceBundle { output: PathBuf },
    /// Render the most recent in-memory report in a different format.
    Output {
        format: OutputFormat,
        path: Option<PathBuf>,
    },
    /// Markdown report convenience.
    Report { no_redact: bool },
    /// Plugin management.
    Plugins(PluginsAction),
    /// Help.
    Help { topic: Option<String> },
}

#[derive(Debug, Clone)]
pub enum QuirksAction {
    Match,
    List,
    Validate,
    DiffRuntime,
}

#[derive(Debug, Clone)]
pub enum PluginsAction {
    List,
    Describe { name: String },
    Exec { name: String },
}

/// Parse the positional tokens into a sequence of chained Commands.
///
/// Errors are returned with a leading hint about the offending token; caller
/// reports them and exits with EXIT_ERROR.
pub fn parse_commands(tokens: &[String]) -> Result<Vec<Command>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.as_str() {
            "audit" | "a" | "all" => {
                out.push(Command::Audit);
                i += 1;
            }
            "discover" => {
                i += 1;
                let domains = collect_domain_args(tokens, &mut i)?;
                if domains.is_empty() {
                    return Err(
                        "`discover` requires at least one domain name; try `lamboot-capcheck help`"
                            .to_string(),
                    );
                }
                out.push(Command::Discover { domains });
            }
            "verify" => {
                i += 1;
                let domains = collect_domain_args(tokens, &mut i)?;
                if domains.is_empty() {
                    return Err(
                        "`verify` requires at least one domain name; try `lamboot-capcheck help`"
                            .to_string(),
                    );
                }
                out.push(Command::Verify { domains });
            }
            "check" => {
                i += 1;
                let name = tokens.get(i).cloned().ok_or_else(|| {
                    "`check` requires a check name (e.g. `secure-boot.cert-chain`)".to_string()
                })?;
                i += 1;
                out.push(Command::Check { check_name: name });
            }
            "quirks" => {
                i += 1;
                let mut action = QuirksAction::Match;
                if i < tokens.len() {
                    match tokens[i].as_str() {
                        "--list" => {
                            action = QuirksAction::List;
                            i += 1;
                        }
                        "--match" => {
                            action = QuirksAction::Match;
                            i += 1;
                        }
                        "--validate" => {
                            action = QuirksAction::Validate;
                            i += 1;
                        }
                        "--diff-runtime" => {
                            action = QuirksAction::DiffRuntime;
                            i += 1;
                        }
                        _ => {}
                    }
                }
                out.push(Command::Quirks(action));
            }
            "baseline" => {
                i += 1;
                let sub = tokens
                    .get(i)
                    .cloned()
                    .ok_or_else(|| "`baseline` requires `save` or `diff`".to_string())?;
                i += 1;
                match sub.as_str() {
                    "save" => {
                        let path = tokens
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "`baseline save` requires a path".to_string())?;
                        i += 1;
                        let include_verification =
                            consume_flag(tokens, &mut i, "--include-verification");
                        out.push(Command::BaselineSave {
                            path: PathBuf::from(path),
                            include_verification,
                        });
                    }
                    "diff" => {
                        let a = tokens
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "`baseline diff` requires a path".to_string())?;
                        i += 1;
                        // Second path is optional. If present, two-baseline diff.
                        let second_path = tokens.get(i).filter(|s| !s.starts_with("--")).cloned();
                        let exit_on_regression =
                            consume_flag(tokens, &mut i, "--exit-on-regression");
                        if let Some(b) = second_path {
                            i += 1;
                            let exit_on_regression = exit_on_regression
                                || consume_flag(tokens, &mut i, "--exit-on-regression");
                            out.push(Command::BaselineDiffPair {
                                a: PathBuf::from(a),
                                b: PathBuf::from(b),
                                exit_on_regression,
                            });
                        } else {
                            out.push(Command::BaselineDiff {
                                path: PathBuf::from(a),
                                exit_on_regression,
                            });
                        }
                    }
                    other => return Err(format!("`baseline {}` not recognized", other)),
                }
            }
            "snapshot" => {
                i += 1;
                let bundle = peek_flag_value(tokens, &mut i, "--bundle")
                    .ok_or_else(|| "`snapshot --bundle <DIR>` required".to_string())?;
                out.push(Command::Snapshot {
                    bundle: PathBuf::from(bundle),
                });
            }
            "evidence-bundle" => {
                i += 1;
                let output = peek_flag_value(tokens, &mut i, "--output")
                    .ok_or_else(|| "`evidence-bundle --output <DIR>` required".to_string())?;
                out.push(Command::EvidenceBundle {
                    output: PathBuf::from(output),
                });
            }
            "output" => {
                i += 1;
                let mut format = OutputFormat::Human;
                let mut path = None;
                while i < tokens.len() && tokens[i].starts_with("--") {
                    match tokens[i].as_str() {
                        "--format" => {
                            i += 1;
                            let v = tokens
                                .get(i)
                                .cloned()
                                .ok_or_else(|| "`output --format` requires a value".to_string())?;
                            format = parse_format(&v)?;
                            i += 1;
                        }
                        "--output" => {
                            i += 1;
                            let v = tokens
                                .get(i)
                                .cloned()
                                .ok_or_else(|| "`output --output` requires a path".to_string())?;
                            path = Some(PathBuf::from(v));
                            i += 1;
                        }
                        _ => break,
                    }
                }
                out.push(Command::Output { format, path });
            }
            "report" => {
                i += 1;
                let no_redact = consume_flag(tokens, &mut i, "--no-redact");
                out.push(Command::Report { no_redact });
            }
            "plugins" => {
                i += 1;
                if i < tokens.len() {
                    match tokens[i].as_str() {
                        "--list" => {
                            out.push(Command::Plugins(PluginsAction::List));
                            i += 1;
                        }
                        "--describe" => {
                            i += 1;
                            let name = tokens.get(i).cloned().ok_or_else(|| {
                                "`plugins --describe <NAME>` required".to_string()
                            })?;
                            i += 1;
                            out.push(Command::Plugins(PluginsAction::Describe { name }));
                        }
                        "--exec" => {
                            i += 1;
                            let name = tokens
                                .get(i)
                                .cloned()
                                .ok_or_else(|| "`plugins --exec <NAME>` required".to_string())?;
                            i += 1;
                            out.push(Command::Plugins(PluginsAction::Exec { name }));
                        }
                        _ => {
                            return Err(format!(
                                "`plugins` expects --list / --describe / --exec, got {}",
                                tokens[i]
                            ));
                        }
                    }
                } else {
                    out.push(Command::Plugins(PluginsAction::List));
                }
            }
            "help" | "h" => {
                i += 1;
                let topic = tokens.get(i).cloned();
                if topic.is_some() {
                    i += 1;
                }
                out.push(Command::Help { topic });
            }
            other => {
                // Stray token. If it parses as a domain on its own (rare), treat as
                // `verify <domain>` for ergonomics. Otherwise error.
                if let Some(d) = DomainName::from_cli_name(other) {
                    out.push(Command::Verify { domains: vec![d] });
                    i += 1;
                } else {
                    return Err(format!(
                        "unrecognized subcommand or token: {} - try `lamboot-capcheck help`",
                        other
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn collect_domain_args(tokens: &[String], i: &mut usize) -> Result<Vec<DomainName>, String> {
    let mut out = Vec::new();
    while *i < tokens.len() {
        let t = &tokens[*i];
        if t.starts_with("--") {
            break;
        }
        if let Some(d) = DomainName::from_cli_name(t) {
            out.push(d);
            *i += 1;
        } else if is_subcommand_keyword(t) {
            // Another chained subcommand - stop collecting.
            break;
        } else {
            return Err(format!(
                "{} is not a recognized domain name; try `lamboot-capcheck help`",
                t
            ));
        }
    }
    Ok(out)
}

fn is_subcommand_keyword(t: &str) -> bool {
    matches!(
        t,
        "audit"
            | "a"
            | "all"
            | "discover"
            | "verify"
            | "check"
            | "quirks"
            | "baseline"
            | "snapshot"
            | "evidence-bundle"
            | "output"
            | "report"
            | "plugins"
            | "help"
            | "h"
    )
}

fn consume_flag(tokens: &[String], i: &mut usize, flag: &str) -> bool {
    if *i < tokens.len() && tokens[*i] == flag {
        *i += 1;
        true
    } else {
        false
    }
}

fn peek_flag_value(tokens: &[String], i: &mut usize, flag: &str) -> Option<String> {
    if *i < tokens.len() && tokens[*i] == flag {
        *i += 1;
        if *i < tokens.len() {
            let v = tokens[*i].clone();
            *i += 1;
            return Some(v);
        }
    }
    // Accept --flag=value too
    if *i < tokens.len() {
        let t = &tokens[*i];
        if let Some(rest) = t.strip_prefix(&format!("{}=", flag)) {
            let v = rest.to_string();
            *i += 1;
            return Some(v);
        }
    }
    None
}

fn parse_format(s: &str) -> Result<OutputFormat, String> {
    match s {
        "human" => Ok(OutputFormat::Human),
        "json" => Ok(OutputFormat::Json),
        "junit-xml" => Ok(OutputFormat::JunitXml),
        "markdown" => Ok(OutputFormat::Markdown),
        "csv" => Ok(OutputFormat::Csv),
        "sarif" => Ok(OutputFormat::Sarif),
        _ => Err(format!("unknown format: {}", s)),
    }
}
