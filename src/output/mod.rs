//! Output rendering - trait Formatter + factory.

pub mod csv;
pub mod human;
pub mod json;
pub mod junit_xml;
pub mod markdown;
pub mod sarif;

use crate::cli::OutputFormat;
use crate::report::CapcheckReport;

pub trait Formatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String>;
}

#[derive(Default)]
pub struct FormatterOptions {
    pub ansi: bool,
    pub redact: bool,
}

/// Pick a formatter. Format defaults govern PII handling:
/// - markdown defaults to redact=ON
/// - all others default to redact=OFF
/// Callers may override with explicit FormatterOptions.
pub fn pick(format: OutputFormat, ansi: bool) -> Box<dyn Formatter> {
    pick_with(
        format,
        FormatterOptions {
            ansi,
            redact: format_default_redact(format),
        },
    )
}

/// Redacts the report structure once, then hands it to the wrapped formatter.
struct RedactingFormatter {
    inner: Box<dyn Formatter>,
}

impl Formatter for RedactingFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        self.inner.format(&crate::redact::redact_report(report))
    }
}

pub fn pick_with(format: OutputFormat, opts: FormatterOptions) -> Box<dyn Formatter> {
    let formatter = pick_unredacted(format, &opts);
    if opts.redact && format != OutputFormat::Markdown {
        return Box::new(RedactingFormatter { inner: formatter });
    }
    formatter
}

fn pick_unredacted(format: OutputFormat, opts: &FormatterOptions) -> Box<dyn Formatter> {
    match format {
        OutputFormat::Human => Box::new(human::HumanFormatter::new(opts.ansi)),
        OutputFormat::Json => Box::new(json::JsonFormatter::default()),
        OutputFormat::JunitXml => Box::new(junit_xml::JunitXmlFormatter),
        OutputFormat::Markdown => Box::new(markdown::MarkdownFormatter {
            redact: opts.redact,
        }),
        OutputFormat::Csv => Box::new(csv::CsvFormatter),
        OutputFormat::Sarif => Box::new(sarif::SarifFormatter),
    }
}

pub fn format_default_redact(format: OutputFormat) -> bool {
    matches!(format, OutputFormat::Markdown)
}
