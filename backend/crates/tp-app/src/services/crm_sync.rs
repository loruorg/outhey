//! One explicitly requested sync between existing CRM records.

mod mapping;
pub use mapping::{Change, Plan, prepare};
use std::time::Duration;

use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tp_db::crypto::{
    dek,
    envelope::{Aad, Envelope},
};
use tp_db::repo::provider_batch::ProviderRow;
use tp_domain::error::DomainError;
use tp_domain::ids::WorkspaceId;
use tp_mail::egress::Purpose;
use url::Url;

use super::domain::egress_guard;
use crate::AppCtx;

pub fn problem(detail: &'static str) -> DomainError {
    DomainError::field("/crm", "invalid_record", detail)
}

/// Credentials can only be sent to the account host the operator supplied.
pub fn origin(provider: &str, raw: &str) -> Result<Url, DomainError> {
    let url = Url::parse(raw.trim())
        .map_err(|_| problem("Enter the HTTPS address of the CRM account."))?;
    let host = url.host_str().unwrap_or_default();
    let allowed = match provider {
        "salesforce" => host.ends_with(".my.salesforce.com"),
        "pipedrive" => host
            .strip_suffix(".pipedrive.com")
            .is_some_and(|label| !label.contains('.')),
        _ => false,
    };
    if !allowed
        || url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || host.split('.').any(|part| {
            part.is_empty()
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(problem(
            "Use your account origin on pipedrive.com or my.salesforce.com. Remove the path and query.",
        ));
    }
    Ok(url)
}

/// The first 15 `Salesforce` characters are case sensitive and identify the record.
pub fn external_id<'a>(provider: &str, kind: &str, id: &'a str) -> Result<&'a str, DomainError> {
    if kind != "contact" && kind != "deal" {
        return Err(problem("Choose a contact or deal."));
    }
    match provider {
        "pipedrive"
            if !id.starts_with('0')
                && id.bytes().all(|b| b.is_ascii_digit())
                && id.parse::<i64>().is_ok() =>
        {
            Ok(id)
        }
        "salesforce"
            if matches!(id.len(), 15 | 18)
                && id.bytes().all(|b| b.is_ascii_alphanumeric())
                && id.starts_with(if kind == "contact" { "003" } else { "006" }) =>
        {
            id.get(..15)
                .ok_or_else(|| problem("Check the Salesforce ID."))
        }
        _ => Err(problem(
            "Enter the numeric Pipedrive ID or the Salesforce Contact or Opportunity ID.",
        )),
    }
}

#[derive(Debug)]
pub struct Remote {
    url: Url,
    token: SecretString,
    client: reqwest::Client,
}

impl Remote {
    pub async fn new(
        ctx: &AppCtx,
        workspace: WorkspaceId,
        provider: &ProviderRow,
        secret: (Vec<u8>, Vec<u8>, String, String),
        kind: &str,
        id: &str,
    ) -> Result<Self, DomainError> {
        let mut url = origin(
            &provider.slug,
            provider.base_url.as_deref().unwrap_or_default(),
        )?;
        let id = external_id(&provider.slug, kind, id)?;
        let path = match (provider.slug.as_str(), kind) {
            ("pipedrive", "contact") => "api/v2/persons",
            ("pipedrive", "deal") => "api/v2/deals",
            ("salesforce", "contact") => "services/data/v62.0/sobjects/Contact",
            ("salesforce", "deal") => "services/data/v62.0/sobjects/Opportunity",
            _ => return Err(problem("Select a supported record type.")),
        };
        url.set_path(&format!("/{path}/{id}"));
        let denied =
            || problem("The CRM destination is unavailable. Check the server network policy.");
        let client = egress_guard(ctx.config())
            .map_err(|_| denied())?
            .http_client(Purpose::Integration, &url)
            .await
            .map_err(|_| denied())?;
        let no_key = || problem("Reconnect this CRM account with a new access token.");
        let (ciphertext, nonce, key, alg) = secret;
        let envelope =
            Envelope::from_columns(ciphertext, &nonce, &key, Some(&alg)).map_err(|_| no_key())?;
        let clear = envelope
            .open(
                ctx.keyring().ok_or_else(no_key)?,
                dek::PROVIDER_SECRET,
                &Aad::for_row(workspace.as_uuid(), "provider", "secret", provider.id),
            )
            .map_err(|_| no_key())?;
        let token = SecretString::from(String::from_utf8(clear.to_vec()).map_err(|_| no_key())?);
        Ok(Self { url, token, client })
    }

    pub async fn request(&self, patch: Option<&Value>) -> Result<Value, DomainError> {
        let request = match patch {
            Some(body) => self.client.patch(self.url.clone()).json(body),
            None => self.client.get(self.url.clone()),
        };
        let unreachable = || {
            problem(
                "The CRM did not confirm the request. Preview the record again before you retry.",
            )
        };
        let mut response = request
            .bearer_auth(self.token.expose_secret())
            .timeout(Duration::from_secs(8))
            .send()
            .await
            .map_err(|_| unreachable())?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::NO_CONTENT if patch.is_some() => return Ok(Value::Null),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(problem(
                    "Renew the CRM token and check the record permissions.",
                ));
            }
            StatusCode::NOT_FOUND => {
                return Err(problem(
                    "No matching CRM record. Check the account and record ID.",
                ));
            }
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(problem(
                    "The CRM reached its request limit. Try again later.",
                ));
            }
            _ => {
                return Err(problem(
                    "The CRM refused this request. Check the record and field permissions.",
                ));
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unreachable())? {
            if bytes.len().saturating_add(chunk.len()) > 1_048_576 {
                return Err(problem("This CRM record exceeds the size limit."));
            }
            bytes.extend_from_slice(&chunk);
        }
        let result: Value = serde_json::from_slice(&bytes).map_err(|_| unreachable())?;
        if result.get("success") == Some(&Value::Bool(false)) {
            return Err(problem(
                "The CRM rejected the record. Check your field permissions.",
            ));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_exclude_non_account_destinations() {
        assert!(origin("salesforce", "https://company.sandbox.my.salesforce.com").is_ok());
        assert!(origin("pipedrive", "https://company.pipedrive.com").is_ok());
        for url in [
            "https://a.pipedrive.com.example.test",
            "https://a.pipedrive.com/redirect",
            "https://a.pipedrive.com:8443",
            "https://a.pipedrive.com?x=1",
            "http://a.pipedrive.com",
        ] {
            assert!(origin("pipedrive", url).is_err());
        }
    }
    #[test]
    fn external_ids_bind_to_the_correct_object() {
        assert_eq!(
            external_id("salesforce", "contact", "003ABC000000123AAA").ok(),
            Some("003ABC000000123")
        );
        assert!(external_id("salesforce", "deal", "003ABC000000123").is_err());
        assert!(external_id("pipedrive", "deal", "1/2").is_err());
        assert!(external_id("pipedrive", "deal", "12").is_ok());
    }
}
