//! A sweep records one DKIM verdict with evidence for every configured selector.

use super::{CheckDraft, catalogue::Finding, resolver_counts};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_db::repo::domain as repo;
use tp_domain::deliverability::dkim::{self, RECOMMENDED_RSA_KEY_BITS};
use tp_domain::error::DomainError;
use tp_mail::dkim::published::{self, InvalidKey, PublishedKey};
use tp_mail::dns::checker::RecordFetch;

pub(super) fn normalize(domain: &str, input: &[String]) -> Result<Vec<String>, DomainError> {
    if input.len() > 8 {
        return Err(DomainError::field(
            "/selectors",
            "too_many",
            "Enter up to eight DKIM selectors.",
        ));
    }
    let mut selectors = Vec::new();
    for raw in input {
        let selector = raw.trim().to_ascii_lowercase();
        if dkim::validate_selector(&selector).is_err()
            || !selector.starts_with(|c: char| c.is_ascii_alphanumeric())
            || selector.split('.').any(|part| part == "_domainkey")
            || dkim::selector_record_name(&selector, domain).len() > 253
            || selectors.contains(&selector)
        {
            return Err(DomainError::field(
                "/selectors",
                "invalid_selector",
                "Enter distinct DKIM selectors of up to 63 characters. Leave out the domain and ._domainkey.",
            ));
        }
        selectors.push(selector);
    }
    Ok(selectors)
}

pub(super) fn selectors(configured: &[String], keys: &[repo::DkimKeyRow]) -> Vec<String> {
    let mut result = configured.to_vec();
    for key in keys {
        if key.key_origin != "provider_managed"
            && !matches!(key.rotation_state.as_str(), "revoked" | "retired")
            && !result.contains(&key.selector)
        {
            result.push(key.selector.clone());
        }
    }
    result
}

#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
enum Verdict {
    Pass,
    Warn,
    Unknown,
    Fail,
}

impl Verdict {
    const fn status(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Unknown => "unknown",
            Self::Fail => "fail",
        }
    }
}

struct Observation {
    verdict: Verdict,
    code: &'static str,
    detail: String,
    key: Option<PublishedKey>,
}

impl Observation {
    fn issue(verdict: Verdict, code: &'static str, detail: String) -> Self {
        Self {
            verdict,
            code,
            detail,
            key: None,
        }
    }
}

fn inspect(domain: &str, selector: &str, fetch: &RecordFetch) -> Observation {
    let name = dkim::selector_record_name(selector, domain);
    if fetch.error.is_some()
        || fetch.disagreement
        || !fetch.name.eq_ignore_ascii_case(&name)
        || !fetch.consensus.as_ref().is_some_and(|votes| {
            votes.is_usable()
                && !votes.disagreement
                && votes.records == fetch.values
                && votes
                    .answers
                    .iter()
                    .filter(|item| item.error.is_none())
                    .all(|item| item.records == fetch.values)
        })
    {
        return Observation::issue(
            Verdict::Unknown,
            "dkim.lookup_unconfirmed",
            format!(
                "DNS servers did not confirm the same answer for {name}. Check again after the records update."
            ),
        );
    }
    let Some(value) = fetch.single() else {
        return if fetch.values.is_empty() {
            Observation::issue(
                Verdict::Fail,
                "dkim.selector_not_published",
                format!("No TXT record resolved at {name}."),
            )
        } else {
            Observation::issue(
                Verdict::Fail,
                "dkim.key_truncated",
                format!(
                    "DNS returned more than one TXT record at {name}. Use one public key per selector."
                ),
            )
        };
    };
    let key = match published::parse(value) {
        Ok(key) => key,
        Err(InvalidKey::Revoked) => {
            return Observation::issue(
                Verdict::Fail,
                "dkim.revoked_empty_p",
                format!("{name} has an empty p= tag. Choose a current selector."),
            );
        }
        Err(InvalidKey::Malformed) => {
            return Observation::issue(
                Verdict::Fail,
                "dkim.key_truncated",
                format!("The public key at {name} is missing or invalid."),
            );
        }
        Err(InvalidKey::Restricted) => {
            return Observation::issue(
                Verdict::Fail,
                "dkim.key_truncated",
                format!("The key at {name} cannot verify email with SHA-256."),
            );
        }
    };
    if key.record.is_testing() {
        return Observation::issue(
            Verdict::Warn,
            "dkim.testing_mode",
            format!("{name} still has the testing flag."),
        );
    }
    if key.record.permits_sha1() {
        return Observation::issue(
            Verdict::Warn,
            "dkim.sha1_permitted",
            format!("{name} permits SHA-1."),
        );
    }
    if key
        .bits
        .and_then(|bits| u32::try_from(bits).ok())
        .is_some_and(|bits| bits < RECOMMENDED_RSA_KEY_BITS)
    {
        return Observation::issue(
            Verdict::Warn,
            "dkim.key_too_small",
            format!("{name} uses an RSA key shorter than 2048 bits."),
        );
    }
    Observation {
        verdict: Verdict::Pass,
        code: "dkim.pass",
        detail: format!("The public key at {name} is valid."),
        key: Some(key),
    }
}

pub(super) fn evaluate(
    domain: &str,
    checks: &[(String, RecordFetch)],
) -> (CheckDraft, Vec<(String, PublishedKey)>) {
    let mut evidence = Vec::new();
    let mut records = Vec::new();
    let mut keys = Vec::new();
    let mut findings = Vec::new();
    let mut verdict = Verdict::Pass;
    let mut minimum = None;
    if checks.is_empty() {
        verdict = Verdict::Fail;
        findings.push(Finding {
            code: "dkim.no_selector_configured",
            detail: "Enter the selector your mail provider uses to sign email.".to_owned(),
            data: serde_json::json!({}),
            advisory: false,
        });
    }
    for (selector, fetch) in checks {
        let result = inspect(domain, selector, fetch);
        verdict = verdict.max(result.verdict);
        let counts = resolver_counts(fetch);
        minimum = Some(minimum.map_or(counts, |(count, agreement): (i16, i16)| {
            (count.min(counts.0), agreement.min(counts.1))
        }));
        let detail = serde_json::json!({
            "selector":selector, "name":fetch.name, "status":result.verdict.status(),
            "algorithm":result.key.as_ref().map(|key|key.record.key_type.as_str()),
            "bits":result.key.as_ref().and_then(|key|key.bits),
        });
        evidence.push(detail.clone());
        findings.push(Finding {
            code: result.code,
            detail: result.detail,
            data: detail,
            advisory: false,
        });
        records.extend(
            fetch
                .values
                .iter()
                .filter(|value| !value.contains('\0'))
                .cloned(),
        );
        if let Some(key) = result.key {
            keys.push((selector.clone(), key));
        }
    }
    let (resolver_count, resolver_agreement) = minimum.unwrap_or_default();
    let check = CheckDraft {
        record_kind: "dkim".to_owned(),
        expectation_id: None,
        status: verdict.status().to_owned(),
        observed_value: match records.as_slice() {
            [value] => Some(value.clone()),
            _ => None,
        },
        observed_records: records,
        parse_tree: serde_json::json!({"selectors":evidence}),
        resolver_count,
        resolver_agreement,
        findings,
    };
    (check, keys)
}

pub(super) async fn persist(
    conn: &mut PgConnection,
    row: &repo::DomainRow,
    verified: &[(String, PublishedKey)],
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    let mut active = Vec::new();
    for (selector, key) in verified {
        if !row.provider_dkim_selectors.contains(selector) {
            continue;
        }
        let Some(public_key) = key.record.public_key_base64.as_ref() else {
            continue;
        };
        let data = repo::NewDkimKey {
            id: repo::DkimKeyId::new(),
            workspace_id: row.workspace_id,
            domain_id: row.id,
            selector: selector.clone(),
            algorithm: key.record.key_type.as_str().to_owned(),
            bits: key.bits,
            public_key: public_key.clone(),
            public_txt: key.record.raw.clone(),
            split_txt: tp_mail::dkim::segment(&key.record.raw),
            private: None,
            key_origin: "provider_managed".to_owned(),
            created_by: None,
        };
        repo::note_provider_key(conn, &data, now).await?;
        active.push(selector.clone());
    }
    repo::clear_provider_observations(conn, row.workspace_id, row.id, &active).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_mail::dns::resolver::{Consensus, ResolverAnswer};

    const DOMAIN: &str = "example.org";

    fn fixture(selector: &str, records: &[&str]) -> (String, RecordFetch) {
        let values: Vec<String> = records.iter().map(|txt| (*txt).to_owned()).collect();
        let votes = Consensus {
            name: dkim::selector_record_name(selector, DOMAIN),
            records: values.clone(),
            disagreement: false,
            answers: vec![ResolverAnswer {
                resolver: "fixture".to_owned(),
                records: values,
                error: None,
            }],
        };
        (
            selector.to_owned(),
            RecordFetch::from_consensus(votes, None),
        )
    }

    fn public_txt() -> String {
        let key = tp_mail::dkim::generate_ed25519().expect("private fixture");
        format!("k=ed25519; p={}", key.public_base64())
    }

    #[test]
    fn only_save_selector_names() {
        assert_eq!(
            normalize(DOMAIN, &[" Studio ".to_owned(), "x1._a".to_owned()]).expect("selectors"),
            ["studio", "x1._a"]
        );
        assert!(normalize(DOMAIN, &[]).expect("clear").is_empty());
        for bad in [
            "",
            "-test",
            "key._domainkey.example.org",
            "key..a",
            "v=DKIM1",
            "a b",
            "bad_@",
            "foo/1",
        ] {
            assert!(normalize(DOMAIN, &[bad.to_owned()]).is_err());
        }
        assert!(normalize(DOMAIN, &["Studio".to_owned(), "studio".to_owned()]).is_err());
        let many: Vec<String> = (0..9).map(|i| format!("s{i}")).collect();
        assert!(normalize(DOMAIN, &many).is_err());
    }

    #[test]
    fn every_configured_selector_needs_a_valid_answer() {
        let key = public_txt();
        let first = fixture("selector1", &[&key]);
        let second = fixture("selector2", &[&key]);
        let (check, keys) = evaluate(DOMAIN, &[first.clone(), second]);
        assert_eq!(check.status, "pass");
        assert_eq!(keys.len(), 2);
        assert_eq!(check.findings.len(), 2);
        assert_eq!(check.resolver_count, 1);
        assert_eq!(check.resolver_agreement, 1);
        let (check, keys) = evaluate(DOMAIN, &[first, fixture("selector2", &[])]);
        assert_eq!(check.status, "fail");
        assert_eq!(check.findings.len(), 2);
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn a_bad_or_missing_key_cannot_pass() {
        assert_eq!(evaluate(DOMAIN, &[]).0.status, "fail");
        let key = public_txt();
        for records in [
            vec!["p="],
            vec!["p=AAAA"],
            vec!["k=ed25519"],
            vec![&key, &key],
            vec![],
        ] {
            let (check, keys) = evaluate(DOMAIN, &[fixture("studio", &records)]);
            assert_eq!(check.status, "fail");
            assert!(keys.is_empty());
        }
        let testing = format!("{key}; t=y");
        let (check, keys) = evaluate(DOMAIN, &[fixture("studio", &[&testing])]);
        assert_eq!(check.status, "warn");
        assert!(keys.is_empty());
    }

    #[test]
    fn an_unconfirmed_or_unrelated_record_cannot_pass() {
        let key = public_txt();
        let mut missing = fixture("studio", &[&key]);
        missing.1.consensus = None;
        let mut conflict = fixture("studio", &[&key]);
        conflict.1.disagreement = true;
        let mut wrong_host = fixture("old", &[&key]);
        wrong_host.0 = "studio".to_owned();
        for invalid in [missing, conflict, wrong_host] {
            let (check, keys) = evaluate(DOMAIN, &[invalid]);
            assert_eq!(check.status, "unknown");
            assert!(keys.is_empty());
        }
    }
}
