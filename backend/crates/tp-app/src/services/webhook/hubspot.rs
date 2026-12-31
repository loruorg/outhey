use secrecy::{ExposeSecret as _, SecretString};
use tp_db::crypto::dek::WEBHOOK_AUTH_HEADER;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::crypto::master::Keyring;
use tp_db::repo::{lead, webhook::WebhookRow};
use tp_db::{DbError, WorkspaceScope, scoped_transaction};
use tp_domain::error::DomainError;
use tp_domain::ids::{LeadId, WebhookId, WorkspaceId};

use super::{AppCtx, WebhookError};

pub(super) const API: &str = "https://api.hubapi.com/crm/v3/objects/contacts/batch/upsert";
pub(super) const ORIGIN: &str = "https://api.hubapi.com";

pub(super) fn validate_types(events: &[String]) -> Result<(), WebhookError> {
    if events.is_empty()
        || !events
            .iter()
            .all(|name| matches!(name.as_str(), "lead_created" | "lead_updated"))
    {
        return Err(DomainError::field(
            "/event_types",
            "invalid_events",
            "Select lead creation or lead updates for HubSpot.",
        )
        .into());
    }
    Ok(())
}

fn aad(workspace: WorkspaceId, webhook: WebhookId) -> Aad {
    Aad::for_row(
        workspace.as_uuid(),
        "webhook",
        "auth_header",
        webhook.as_uuid(),
    )
}

pub(super) fn seal(
    keyring: &Keyring,
    workspace: WorkspaceId,
    webhook: WebhookId,
    token: &SecretString,
) -> Result<Envelope, WebhookError> {
    let value = token.expose_secret().trim();
    if value.is_empty() || value.len() > 2048 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(DomainError::field(
            "/hubspot_token",
            "invalid_token",
            "Enter a HubSpot private app token.",
        )
        .into());
    }
    Ok(Envelope::seal(
        keyring,
        WEBHOOK_AUTH_HEADER,
        &aad(workspace, webhook),
        value.as_bytes(),
    )
    .map_err(DbError::from)?)
}

pub(super) fn open(
    keyring: &Keyring,
    row: &WebhookRow,
    target: &str,
) -> Result<SecretString, WebhookError> {
    // A saved credential must stay bound to the provider and API operation.
    if target != API || row.url != ORIGIN {
        return Err(DomainError::field(
            "/url",
            "wrong_destination",
            "Reconnect the HubSpot account.",
        )
        .into());
    }
    let sealed = Envelope::from_columns(
        row.auth_header_ciphertext
            .clone()
            .ok_or(WebhookError::NoSecret)?,
        row.auth_header_nonce
            .as_deref()
            .ok_or(WebhookError::NoSecret)?,
        row.auth_header_key_id
            .as_deref()
            .ok_or(WebhookError::NoSecret)?,
        None,
    )
    .map_err(DbError::from)?;
    let token = sealed
        .open(keyring, WEBHOOK_AUTH_HEADER, &aad(row.workspace_id, row.id))
        .map_err(DbError::from)?;
    Ok(SecretString::from(
        String::from_utf8(token.to_vec()).map_err(|_| WebhookError::NoSecret)?,
    ))
}

// Read the current contact so an older retry cannot restore a deleted or stale lead.
pub(super) async fn contact_body(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    data: &serde_json::Value,
) -> Result<Option<String>, WebhookError> {
    let Some(id) = data
        .get("id")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<LeadId>().ok())
    else {
        return Ok(None);
    };
    let scope = WorkspaceScope::system_for(workspace);
    let row = scoped_transaction(ctx.pool(), &scope, move |conn| {
        Box::pin(async move { lead::find(conn, workspace, id).await })
    })
    .await?;
    let Some(lead) = row.filter(|lead| {
        lead.deleted_at.is_none()
            && lead.merged_into_lead_id.is_none()
            && lead.suppressed_at.is_none()
    }) else {
        return Ok(None);
    };
    Ok(lead
        .email
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|email| {
            contact(
                email,
                [
                    ("firstname", lead.first_name),
                    ("lastname", lead.last_name),
                    ("company", lead.company_name),
                    ("jobtitle", lead.title),
                ],
            )
        }))
}

fn contact(email: &str, fields: [(&str, Option<String>); 4]) -> String {
    let mut properties = serde_json::Map::new();
    properties.insert("email".to_owned(), email.into());
    for (key, value) in fields {
        if let Some(text) = value.filter(|text| !text.trim().is_empty()) {
            properties.insert(key.to_owned(), text.into());
        }
    }
    serde_json::json!({"inputs": [{"idProperty":"email", "id": email,"properties": properties}]})
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_contact_events_can_reach_the_crm() {
        assert!(validate_types(&["lead_created".into(), "lead_updated".into()]).is_ok());
        assert!(validate_types(&["lead_created".into(), "reply_received".into()]).is_err());
        assert!(validate_types(&["all_events".into()]).is_err());
    }

    #[test]
    fn updates_use_email_identity_and_omit_absent_fields() -> Result<(), serde_json::Error> {
        let email = "reader@example.test";
        let text = contact(
            email,
            [
                ("firstname", Some("Kit".into())),
                ("lastname", None),
                ("company", Some(String::new())),
                ("jobtitle", None),
            ],
        );
        let result: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            result,
            serde_json::json!({"inputs":[{"id":email, "idProperty":"email", "properties":{"email":email,"firstname":"Kit"}}]})
        );
        Ok(())
    }
}
