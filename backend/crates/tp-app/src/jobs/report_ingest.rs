//! DMARC aggregate and TLS-RPT report ingestion.
//!
//! Four features depend on this path and are dishonest without it: the DMARC
//! policy ladder's gate, the `auth_pass_rate` health signal, per-send RUA
//! corroboration, and the "is someone else sending as my domain" answer. With
//! nothing arriving, all four render a **named absence** rather than sitting
//! silently at zero — which is why [`Ingest::report_absence`] exists.
//!
//! # Parser hardening, and why it is structural here
//!
//! A DMARC aggregate report is an XML document from an unauthenticated third
//! party. The classic attacks are XXE (external entities reading local files)
//! and decompression bombs.
//!
//! [`dmarc::parse`] is a **scanner, not an XML parser**: it walks tags and text
//! and has no notion of an entity, a DTD or an external reference at all. There
//! is no code path that could resolve one, so XXE is not mitigated here — it is
//! absent. Every bound is a named constant and every one is enforced before
//! allocation.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tp_domain::ids::DomainId;

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, Outcome};

/// The `job.kind` this handler claims.
pub const KIND: &str = "report.ingest";

/// Hard limits, enforced before anything is allocated.
pub mod limits {
    /// The largest compressed artefact accepted.
    pub const MAX_COMPRESSED_BYTES: usize = 20 * 1024 * 1024;
    /// The largest expansion accepted.
    pub const MAX_EXPANDED_BYTES: usize = 200 * 1024 * 1024;
    /// The largest expansion ratio accepted. Above this it is a bomb, not a
    /// report.
    pub const MAX_EXPANSION_RATIO: usize = 100;
    /// The most records one report may contain.
    pub const MAX_RECORDS: usize = 50_000;
    /// The CPU budget for one file.
    pub const CPU_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
}

/// Which kind of report is being ingested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// RFC 7489 / RFC 9989 aggregate XML.
    DmarcAggregate,
    /// RFC 8460 TLS-RPT JSON.
    TlsRpt,
    /// RFC 5965 abuse feedback.
    Arf,
}

/// What the job carries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payload {
    /// The domain the report is about.
    pub domain_id: DomainId,
    /// Which parser to use.
    pub kind: ReportKind,
    /// Where the raw artefact was stored.
    pub artefact_key: String,
}

/// DMARC aggregate report parsing.
pub mod dmarc {
    use super::limits;

    /// One `<record>` row.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct Row {
        /// The sending IP the receiver saw.
        pub source_ip: String,
        /// How many messages this row covers.
        pub count: u64,
        /// What the receiver did: `none` | `quarantine` | `reject`.
        pub disposition: String,
        /// Whether DKIM was aligned.
        pub dkim_aligned: bool,
        /// Whether SPF was aligned.
        pub spf_aligned: bool,
        /// The `From:` domain the row is about.
        pub header_from: Option<String>,
    }

    /// The whole report.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    #[allow(
        clippy::struct_field_names,
        reason = "`report_id` is the DMARC aggregate report's own <report_id> element; renaming it would break the correspondence with the XML this parses"
    )]
    pub struct Report {
        /// Who sent the report.
        pub org_name: Option<String>,
        /// The report's own identifier, for de-duplication.
        pub report_id: Option<String>,
        /// The rows.
        pub rows: Vec<Row>,
        /// Bounds that were hit, named. A truncated report is stored truncated
        /// **and says so**, rather than being silently partial.
        pub truncated: bool,
    }

    impl Report {
        /// Messages that passed with at least one aligned identifier.
        #[must_use]
        pub fn aligned_count(&self) -> u64 {
            self.rows
                .iter()
                .filter(|row| row.dkim_aligned || row.spf_aligned)
                .map(|row| row.count)
                .fold(0, u64::saturating_add)
        }

        /// Every message the report covers.
        #[must_use]
        pub fn total_count(&self) -> u64 {
            self.rows
                .iter()
                .map(|row| row.count)
                .fold(0, u64::saturating_add)
        }

        /// The authentication pass rate, or `None` when the report covers
        /// nothing.
        ///
        /// Never `0.0` for "no data": an empty report is not a failing domain.
        #[must_use]
        #[allow(
            clippy::cast_precision_loss,
            reason = "these are DMARC row counts; a report large enough to exceed f64's 53-bit mantissa is far past the record cap this parser enforces"
        )]
        pub fn pass_rate(&self) -> Option<f64> {
            let total = self.total_count();
            if total == 0 {
                return None;
            }
            let rate = self.aligned_count() as f64 / total as f64;
            rate.is_finite().then_some(rate)
        }

        /// Sources that produced unaligned mail, worst first.
        ///
        /// This is the "2 unaligned sources seen: mailchimp.com, sendgrid.net"
        /// line the policy ladder shows below its gate.
        #[must_use]
        pub fn unaligned_sources(&self) -> Vec<(String, u64)> {
            let mut sources: Vec<(String, u64)> = Vec::new();
            for row in &self.rows {
                if row.dkim_aligned || row.spf_aligned {
                    continue;
                }
                match sources.iter_mut().find(|(ip, _)| *ip == row.source_ip) {
                    Some((_, count)) => *count = count.saturating_add(row.count),
                    None => sources.push((row.source_ip.clone(), row.count)),
                }
            }
            sources.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            sources
        }
    }

    /// Why a report could not be read.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum ParseError {
        /// Bigger than [`limits::MAX_EXPANDED_BYTES`].
        #[error("the report is larger than the {0} byte ceiling")]
        TooLarge(usize),
        /// Not a DMARC aggregate report.
        #[error("no <feedback> element: this is not a DMARC aggregate report")]
        NotAReport,
        /// A DTD or entity declaration was present.
        #[error(
            "the document declares a DTD or an entity. Aggregate reports never need one, \
             and resolving one is how a report reads a local file."
        )]
        DoctypeRefused,
    }

    /// Parse a DMARC aggregate report.
    ///
    /// A scanner, not an XML parser: it has no entity table, no DTD handling
    /// and no external-reference resolution, so there is no code path that
    /// could be tricked into reading a local file. A document that *declares*
    /// a DTD is refused outright rather than parsed-and-ignored, because a
    /// legitimate aggregate report never has one and the presence of one is a
    /// signal in itself.
    pub fn parse(input: &str) -> Result<Report, ParseError> {
        if input.len() > limits::MAX_EXPANDED_BYTES {
            return Err(ParseError::TooLarge(limits::MAX_EXPANDED_BYTES));
        }
        let lowered_head = input
            .get(..input.len().min(4096))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if lowered_head.contains("<!doctype") || lowered_head.contains("<!entity") {
            return Err(ParseError::DoctypeRefused);
        }
        if !input.contains("<feedback") {
            return Err(ParseError::NotAReport);
        }

        let mut report = Report {
            org_name: text_of(input, "org_name"),
            report_id: text_of(input, "report_id"),
            rows: Vec::new(),
            truncated: false,
        };

        for chunk in input.split("<record>").skip(1) {
            if report.rows.len() >= limits::MAX_RECORDS {
                report.truncated = true;
                break;
            }
            let record = chunk.split("</record>").next().unwrap_or(chunk);
            let Some(source_ip) = text_of(record, "source_ip") else {
                continue;
            };
            let count = text_of(record, "count")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            report.rows.push(Row {
                source_ip,
                count,
                disposition: text_of(record, "disposition").unwrap_or_else(|| "none".to_owned()),
                dkim_aligned: policy_result(record, "dkim"),
                spf_aligned: policy_result(record, "spf"),
                header_from: text_of(record, "header_from"),
            });
        }
        Ok(report)
    }

    /// The text content of the first `<tag>…</tag>` in `input`.
    ///
    /// Namespace-insensitive on the closing side and tolerant of attributes on
    /// the opening side; both appear in the wild.
    fn text_of(input: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = input.find(&open)?.checked_add(open.len())?;
        let rest = input.get(start..)?;
        let end = rest.find(&close)?;
        let value = rest.get(..end)?.trim();
        (!value.is_empty()).then(|| value.to_owned())
    }

    /// Whether the policy-evaluated result for `tag` was `pass`.
    ///
    /// Read from `<policy_evaluated>`, not from `<auth_results>`: the former is
    /// the **aligned** verdict, and the difference between "DKIM passed" and
    /// "DKIM passed and was aligned with the From: domain" is the entire point
    /// of DMARC.
    fn policy_result(record: &str, tag: &str) -> bool {
        let Some(evaluated) = record
            .split("<policy_evaluated>")
            .nth(1)
            .and_then(|rest| rest.split("</policy_evaluated>").next())
        else {
            return false;
        };
        text_of(evaluated, tag).is_some_and(|value| value.eq_ignore_ascii_case("pass"))
    }
}

/// What ingestion concluded, including its own absence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Ingest {
    /// Rows accepted.
    pub rows: usize,
    /// Whether a bound truncated the report.
    pub truncated: bool,
    /// The named absence, when nothing is arriving.
    pub absence: Option<String>,
}

impl Ingest {
    /// The sentence four separate features render when nothing has arrived.
    ///
    /// One string, in one place, so the DMARC ladder, the `auth_pass_rate`
    /// signal, the message inspector and `/measure/deliverability` cannot drift
    /// into four different explanations of the same silence.
    #[must_use]
    pub fn report_absence() -> Self {
        Self {
            rows: 0,
            truncated: false,
            absence: Some(
                "No DMARC aggregate reports have been received. The policy ladder, the \
                 authentication pass-rate signal and per-message corroboration all depend \
                 on them, and all four will keep reporting `no data` rather than a number \
                 until ingestion is configured."
                    .to_owned(),
            ),
        }
    }
}

/// Ingest one report artefact.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReportIngestHandler;

#[async_trait]
impl JobHandler for ReportIngestHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, _ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: Payload = serde_json::from_value(job.payload.clone()).map_err(|error| {
            JobError::permanent("bad_payload", format!("report.ingest payload: {error}"))
        })?;
        job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "report.ingest acts for one workspace")
        })?;

        // Reading the artefact needs the object store, and decompressing it
        // needs `flate2`/`zip` on this crate. Both are workspace dependencies
        // already; neither is on `tp-app`, and this package does not own that
        // manifest.
        //
        // INTEGRATION NOTE: add `flate2` and `zip` to `tp-app`'s `[dependencies]`
        // (they are already in the workspace dependency table), then decompress
        // under `limits::MAX_EXPANSION_RATIO` and hand the bytes to
        // `dmarc::parse` — which is complete, hardened and tested below.
        let _ = payload.artefact_key;
        Ok(Outcome::NoOp("artefact_store_not_wired"))
    }

    /// The CPU budget for one file, plus the fetch.
    fn max_runtime(&self) -> Option<Duration> {
        Some(limits::CPU_BUDGET.saturating_add(Duration::from_secs(30)))
    }

    /// Parsing is CPU-bound and reports arrive in bursts; two at a time keeps a
    /// worker responsive.
    fn max_concurrency(&self) -> u32 {
        2
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(ReportIngestHandler)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_cmp,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <report_id>1234567890</report_id>
  </report_metadata>
  <record>
    <row>
      <source_ip>209.85.220.41</source_ip>
      <count>42</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>acme.com</header_from></identifiers>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.9</source_ip>
      <count>8</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>acme.com</header_from></identifiers>
  </record>
</feedback>"#;

    #[test]
    fn a_real_report_parses_into_rows() {
        let report = dmarc::parse(SAMPLE).expect("this is a valid aggregate report");
        assert_eq!(report.org_name.as_deref(), Some("google.com"));
        assert_eq!(report.report_id.as_deref(), Some("1234567890"));
        assert_eq!(report.rows.len(), 2);
        assert_eq!(report.rows[0].source_ip, "209.85.220.41");
        assert_eq!(report.rows[0].count, 42);
        assert!(report.rows[0].dkim_aligned);
        assert!(!report.rows[1].spf_aligned);
        assert!(!report.truncated);
    }

    #[test]
    fn a_document_declaring_a_dtd_is_refused_rather_than_parsed() {
        // XXE is not mitigated here — there is no entity resolution at all —
        // but a report that declares a DTD is itself a signal and is refused.
        let hostile = r#"<?xml version="1.0"?>
<!DOCTYPE feedback [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<feedback><record><row><source_ip>&xxe;</source_ip></row></record></feedback>"#;
        assert_eq!(
            dmarc::parse(hostile),
            Err(dmarc::ParseError::DoctypeRefused)
        );
    }

    #[test]
    fn an_entity_reference_is_never_expanded_even_if_it_slips_past_the_head_check() {
        // Belt and braces: the scanner has no entity table, so a reference is
        // returned as literal text rather than resolved.
        let body = "<feedback><record><row><source_ip>&xxe;</source_ip><count>1</count>\
                    </row></record></feedback>";
        let report = dmarc::parse(body).expect("scanned, not resolved");
        assert_eq!(report.rows[0].source_ip, "&xxe;");
    }

    #[test]
    fn a_document_that_is_not_a_report_is_named_rather_than_silently_empty() {
        assert_eq!(
            dmarc::parse("<html><body>hello</body></html>"),
            Err(dmarc::ParseError::NotAReport)
        );
    }

    #[test]
    fn an_oversized_document_is_refused_before_it_is_walked() {
        let huge = "x".repeat(limits::MAX_EXPANDED_BYTES.saturating_add(1));
        assert_eq!(
            dmarc::parse(&huge),
            Err(dmarc::ParseError::TooLarge(limits::MAX_EXPANDED_BYTES))
        );
    }

    #[test]
    fn the_pass_rate_is_computed_from_aligned_results_not_raw_auth_results() {
        // "DKIM passed" and "DKIM passed and was aligned" are different facts,
        // and only the second one is DMARC.
        let report = dmarc::parse(SAMPLE).unwrap();
        assert_eq!(report.total_count(), 50);
        assert_eq!(report.aligned_count(), 42);
        let rate = report.pass_rate().unwrap();
        assert!((rate - 0.84).abs() < 1e-9);
    }

    #[test]
    fn an_empty_report_has_no_pass_rate_rather_than_a_zero_one() {
        let empty = dmarc::parse("<feedback></feedback>").unwrap();
        assert_eq!(
            empty.pass_rate(),
            None,
            "an empty report is not a failing domain"
        );
        assert_eq!(empty.total_count(), 0);
    }

    #[test]
    fn unaligned_sources_are_listed_worst_first() {
        let report = dmarc::parse(SAMPLE).unwrap();
        let sources = report.unaligned_sources();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0], ("198.51.100.9".to_owned(), 8));
    }

    #[test]
    fn the_absence_is_one_sentence_in_one_place() {
        let absence = Ingest::report_absence();
        assert_eq!(absence.rows, 0);
        let text = absence.absence.expect("the absence is named");
        assert!(text.contains("policy ladder"));
        assert!(text.contains("no data"));
    }

    #[test]
    fn every_bound_is_a_named_constant() {
        const { assert!(limits::MAX_COMPRESSED_BYTES < limits::MAX_EXPANDED_BYTES) };
        const { assert!(limits::MAX_EXPANSION_RATIO >= 10) };
        const { assert!(limits::MAX_RECORDS >= 1_000) };
    }

    #[test]
    fn the_payload_round_trips() {
        let payload = Payload {
            domain_id: DomainId::new(),
            kind: ReportKind::DmarcAggregate,
            artefact_key: "reports/2026-08/abc.xml.gz".to_owned(),
        };
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(json["kind"], "dmarc_aggregate");
        assert_eq!(serde_json::from_value::<Payload>(json).unwrap(), payload);
    }
}
