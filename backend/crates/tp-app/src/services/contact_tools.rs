//! Only user-confirmed lead transfers use these credentials.
use super::domain::egress_guard;
use crate::AppCtx;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;
use tp_db::{
    crypto::{
        dek,
        envelope::{Aad, Envelope},
    },
    repo::{
        lead::{self, LeadInput},
        provider_batch::ProviderRow,
    },
};
use tp_domain::{error::DomainError, ids::WorkspaceId};
use tp_mail::egress::Purpose;
use url::Url;

const CLAY: &str = "https://api.clay.com/v3/sources/webhook/";
const COMPANY: &str = "https://api.companyenrich.com/v2/companies/enrich";

pub fn problem(message: &'static str) -> DomainError {
    DomainError::field("/contact_tools", "invalid_transfer", message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hook<'a> {
    url: &'a str,
    auth: Option<&'a str>,
}

fn token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn hook(raw: &str) -> Result<Hook<'_>, DomainError> {
    let invalid = || problem("Paste the Clay webhook URL and check its optional token.");
    let hook: Hook<'_> = serde_json::from_str(raw).map_err(|_| invalid())?;
    let suffix = hook.url.strip_prefix(CLAY).ok_or_else(invalid)?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || hook.auth.is_some_and(|value| !token(value))
    {
        return Err(invalid());
    }
    Ok(hook)
}

/// The webhook URL is a credential. Only the public origin goes on the provider row.
pub fn configure(slug: &str, key: &str) -> Result<&'static str, DomainError> {
    match slug {
        "clay" => {
            hook(key)?;
            Ok("https://api.clay.com")
        }
        "companyenrich" if token(key) => Ok("https://api.companyenrich.com"),
        _ => Err(problem("Enter a valid CompanyEnrich API token.")),
    }
}

pub fn domain(raw: &str) -> Result<String, DomainError> {
    lead::normalize_host(raw)
        .filter(|host| host == raw)
        .ok_or_else(|| problem("Save a valid company domain on the lead first."))
}

#[derive(Debug, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct Details {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub industry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
}

impl Details {
    pub fn into_update(self) -> LeadInput {
        LeadInput {
            company_name: self.company_name,
            industry: self.industry,
            website: self.website,
            ..Default::default()
        }
    }
}

fn details(record: &Value, domain: &str) -> Result<Details, DomainError> {
    if !record
        .get("domain")
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case(domain))
    {
        return Err(problem(
            "CompanyEnrich returned a different domain. Check the company before continuing.",
        ));
    }
    let field = |key: &str| {
        record
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 500 && !s.contains(char::is_control))
            .map(str::to_owned)
    };
    let website = field("website").filter(|value| {
        Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.port().is_none()
                && url
                    .host_str()
                    .is_some_and(|host| host.strip_prefix("www.").unwrap_or(host) == domain)
        })
    });
    Ok(Details {
        company_name: field("name"),
        industry: field("industry"),
        website,
    })
}

pub fn open_key(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    row: &ProviderRow,
    secret: (Vec<u8>, Vec<u8>, String, String),
) -> Result<secrecy::SecretString, DomainError> {
    let invalid = || problem("Reconnect the provider in Integrations.");
    let (ciphertext, nonce, key, alg) = secret;
    let envelope =
        Envelope::from_columns(ciphertext, &nonce, &key, Some(&alg)).map_err(|_| invalid())?;
    let clear = envelope
        .open(
            ctx.keyring().ok_or_else(invalid)?,
            dek::PROVIDER_SECRET,
            &Aad::for_row(workspace.as_uuid(), "provider", "secret", row.id),
        )
        .map_err(|_| invalid())?;
    Ok(secrecy::SecretString::from(
        String::from_utf8(clear.to_vec()).map_err(|_| invalid())?,
    ))
}

async fn client(ctx: &AppCtx, url: &Url) -> Result<reqwest::Client, DomainError> {
    let denied = || problem("The server cannot reach this provider. Check the network policy.");
    egress_guard(ctx.config())
        .map_err(|_| denied())?
        .http_client(Purpose::Integration, url)
        .await
        .map_err(|_| denied())
}

pub async fn send(ctx: &AppCtx, secret: &str, record: &Value) -> Result<(), DomainError> {
    let hook = hook(secret)?;
    let url = Url::parse(hook.url).map_err(|_| problem("Check the Clay webhook URL."))?;
    let mut request = client(ctx, &url)
        .await?
        .post(url)
        .timeout(Duration::from_secs(8))
        .json(record);
    if let Some(auth) = hook.auth {
        request = request.header("x-clay-webhook-auth", auth);
    }
    let response = request
        .send()
        .await
        .map_err(|_| problem("Delivery is uncertain. Check Clay before sending again."))?;
    if !response.status().is_success() {
        return Err(problem(
            "Clay refused the request. Check the webhook and token.",
        ));
    }
    Ok(())
}

pub async fn lookup(
    ctx: &AppCtx,
    secret: &str,
    company_domain: &str,
) -> Result<Details, DomainError> {
    let company = domain(company_domain)?;
    let mut url = Url::parse(COMPANY).map_err(|_| problem("Check the company lookup endpoint."))?;
    url.query_pairs_mut().append_pair("domain", &company);
    let failed =
        || problem("CompanyEnrich did not confirm the lookup. Check usage before trying again.");
    let mut response = client(ctx, &url)
        .await?
        .get(url)
        .timeout(Duration::from_secs(8))
        .bearer_auth(secret)
        .send()
        .await
        .map_err(|_| failed())?;
    match response.status() {
        StatusCode::OK => (),
        StatusCode::NOT_FOUND => {
            return Err(problem("CompanyEnrich found no company for this domain."));
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            return Err(problem("Replace the CompanyEnrich token in Integrations."));
        }
        StatusCode::TOO_MANY_REQUESTS => {
            return Err(problem(
                "CompanyEnrich reached its request limit. Try again later.",
            ));
        }
        _ => return Err(failed()),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
        if bytes.len().saturating_add(chunk.len()) > 1_048_576 {
            return Err(problem("The company record exceeds the size limit."));
        }
        bytes.extend_from_slice(&chunk);
    }
    details(
        &serde_json::from_slice(&bytes).map_err(|_| failed())?,
        &company,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn clay_uses_only_the_source_webhook_path() {
        let input = |url: &str| json!({"url":url,"auth":"example"}).to_string();
        assert!(configure("clay", &input(&format!("{CLAY}pull-in-data-test"))).is_ok());
        for url in [
            "https://api.clay.com.example.test/v3/sources/webhook/abc",
            "https://api.clay.com/v3/sources/webhook/../other",
            "https://api.clay.com/v3/sources/webhook/a?x=1",
            "http://127.0.0.1/",
        ] {
            assert!(configure("clay", &input(url)).is_err());
        }
    }
    #[test]
    fn company_result_must_match_and_stay_on_the_company_domain() -> Result<(), DomainError> {
        let value = json!({"domain":"example.com","website":"https://www.example.com/","name":"Test","employees":"201-500","industry":"Media"});
        assert!(details(&value, "other.example").is_err());
        let found = details(&value, "example.com")?;
        assert_eq!(found.company_name.as_deref(), Some("Test"));
        assert!(found.website.is_some());
        assert_eq!(found.industry.as_deref(), Some("Media"));
        let other = json!({"domain":"example.com","website":"https://example.com.attacker.test/"});
        assert!(details(&other, "example.com")?.website.is_none());
        Ok(())
    }
}
