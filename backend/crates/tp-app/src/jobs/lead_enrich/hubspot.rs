//! Contact lookup uses a fixed origin. Only matching, nonempty values reach the lead.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_domain::ids::WorkspaceId;
use tp_mail::egress::Purpose;
use url::Url;

use super::{Enrichment, EnrichmentAdapter, ProviderConfig, ProviderFailure};
use crate::AppCtx;
use crate::services::domain::egress_guard;

const ENDPOINT: &str = "https://api.hubapi.com/crm/v3/objects/contacts/batch/read";
const FIELDS: &[(&str, &str)] = &[
    ("firstname", "first_name"),
    ("lastname", "last_name"),
    ("jobtitle", "title"),
    ("company", "company_name"),
    ("phone", "phone"),
    ("city", "city"),
    ("state", "state"),
    ("country", "country"),
];

#[derive(Debug)]
pub(super) struct HubSpot;

#[async_trait]
impl EnrichmentAdapter for HubSpot {
    fn slug(&self) -> &'static str {
        "hubspot"
    }

    async fn enrich(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        config: &ProviderConfig,
        subject: &str,
    ) -> Result<Enrichment, ProviderFailure> {
        if !subject.contains('@') {
            return Err(ProviderFailure::NotFound);
        }
        let credentials = Envelope::from_columns(
            config
                .secret_ciphertext
                .clone()
                .ok_or(ProviderFailure::AuthFailed)?,
            config
                .secret_nonce
                .as_deref()
                .ok_or(ProviderFailure::AuthFailed)?,
            config
                .secret_key_id
                .as_deref()
                .ok_or(ProviderFailure::AuthFailed)?,
            None,
        )
        .map_err(|_| ProviderFailure::AuthFailed)?;
        let key = credentials
            .open(
                ctx.keyring().ok_or(ProviderFailure::AuthFailed)?,
                dek::PROVIDER_SECRET,
                &Aad::for_row(workspace.as_uuid(), "provider", "secret", config.id),
            )
            .map_err(|_| ProviderFailure::AuthFailed)?;
        let token = std::str::from_utf8(&key).map_err(|_| ProviderFailure::AuthFailed)?;
        let url = Url::parse(ENDPOINT).map_err(|_| ProviderFailure::Malformed)?;
        let guard = egress_guard(ctx.config()).map_err(|_| ProviderFailure::Cancelled)?;
        let client = guard
            .http_client(Purpose::Integration, &url)
            .await
            .map_err(|_| ProviderFailure::Cancelled)?;
        let properties: Vec<_> = FIELDS
            .iter()
            .map(|(from, _)| *from)
            .chain(["email"])
            .collect();
        let mut response = client
            .post(url)
            .bearer_auth(token)
            .timeout(Duration::from_secs(10))
            .json(&json!({"idProperty":"email","inputs":[{"id":subject}],"properties":properties}))
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        match response.status().as_u16() {
            200 | 207 => (),
            401 | 403 => return Err(ProviderFailure::AuthFailed),
            404 => return Err(ProviderFailure::NotFound),
            429 => return Err(ProviderFailure::RateLimited),
            status => return Err(ProviderFailure::UpstreamError(format!("HTTP {status}"))),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| transport_error(&error))?
        {
            if body.len().saturating_add(chunk.len()) > 131_072 {
                return Err(ProviderFailure::Malformed);
            }
            body.extend_from_slice(&chunk);
        }
        let result = serde_json::from_slice(&body).map_err(|_| ProviderFailure::Malformed)?;
        parse(&result, subject)
    }
}

fn transport_error(error: &reqwest::Error) -> ProviderFailure {
    if error.is_timeout() {
        ProviderFailure::Timeout
    } else {
        ProviderFailure::UpstreamError("Connection failed".to_owned())
    }
}

fn parse(response: &Value, subject: &str) -> Result<Enrichment, ProviderFailure> {
    let contacts = response
        .get("results")
        .and_then(Value::as_array)
        .ok_or(ProviderFailure::Malformed)?;
    let properties = contacts
        .iter()
        .filter(|contact| contact.get("archived").and_then(Value::as_bool) != Some(true))
        .filter_map(|contact| contact.get("properties"))
        .find(|properties| {
            properties
                .get("email")
                .and_then(Value::as_str)
                .is_some_and(|email| email.eq_ignore_ascii_case(subject))
        })
        .ok_or(ProviderFailure::NotFound)?;
    let fields = FIELDS
        .iter()
        .filter_map(|(from, to)| {
            let value = properties.get(from)?.as_str()?.trim();
            if *to == "country" {
                return (value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphabetic()))
                    .then(|| ((*to).to_owned(), value.to_ascii_uppercase()));
            }
            (!value.is_empty() && value.len() <= 500 && !value.contains(char::is_control))
                .then(|| ((*to).to_owned(), value.to_owned()))
        })
        .collect();
    Ok(Enrichment {
        fields,
        ..Enrichment::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_codes_match_the_lead_column() {
        let response =
            json!({"results":[{"properties":{"email":"lead@example.test","country":"ca"}}]});
        let data = parse(&response, "lead@example.test").ok();
        assert_eq!(
            data.as_ref()
                .and_then(|item| item.fields.get("country"))
                .map(String::as_str),
            Some("CA")
        );
    }

    #[test]
    fn only_the_current_contact_and_supported_fields_are_imported() {
        let response = json!({"results":[
            {"properties":{"email":"other@example.test","company":"Elsewhere"}},
            {"archived":true,"properties":{"email":"lead@example.test","company":"Old"}},
            {"properties":{"email":"LEAD@example.test","company":" North ","phone":" ","owner":"Other","email_status":"valid","country":"Canada"}}
        ]});
        let data = parse(&response, "lead@example.test").map(|item| item.fields);
        assert_eq!(
            data,
            Ok([("company_name".to_owned(), "North".to_owned())]
                .into_iter()
                .collect())
        );
        assert_eq!(
            parse(&response, "unknown@example.test"),
            Err(ProviderFailure::NotFound)
        );
    }
}
