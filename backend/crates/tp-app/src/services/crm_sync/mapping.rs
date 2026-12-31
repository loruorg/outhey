use chrono::NaiveDate;
use rust_decimal::{Decimal, prelude::ToPrimitive};
use serde_json::{Map, Value, json};
use tp_domain::error::DomainError;

use super::{external_id, problem};

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Change {
    pub field: String,
    pub current: Option<String>,
    pub proposed: String,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub label: String,
    pub changes: Vec<Change>,
    pub patch: Map<String, Value>,
    pub note: Option<String>,
}

fn text(record: &Value, key: &str) -> Option<String> {
    let raw = record.get(key)?.as_str()?.trim();
    (!raw.is_empty() && raw.len() <= 500 && !raw.contains(char::is_control)).then(|| raw.to_owned())
}

fn primary(record: &Value, key: &str) -> Option<String> {
    let options = record.get(key)?.as_array()?;
    let selected = options
        .iter()
        .find(|item| item.get("primary") == Some(&Value::Bool(true)))
        .or_else(|| options.first())?;
    text(selected, "value")
}

impl Plan {
    fn add(
        &mut self,
        field: &str,
        remote_field: &str,
        push: bool,
        local: Option<String>,
        remote: Option<String>,
    ) {
        let (current, next, key) = if push {
            (remote, local, remote_field)
        } else {
            (local, remote, field)
        };
        if let Some(value) = next
            && current.as_ref() != Some(&value)
        {
            self.changes.push(Change {
                field: field.to_owned(),
                current,
                proposed: value.clone(),
            });
            self.patch.insert(key.to_owned(), value.into());
        }
    }

    fn contact(
        &mut self,
        local: &Value,
        remote: &Value,
        pipe: bool,
        push: bool,
    ) -> Result<(), DomainError> {
        let email = if pipe {
            primary(remote, "emails")
        } else {
            text(remote, "Email")
        };
        let matches = email.as_ref().is_some_and(|value| {
            text(local, "email").is_some_and(|ours| ours.eq_ignore_ascii_case(value))
        });
        if !matches {
            return Err(problem(
                "The primary email addresses differ. Select the matching contact.",
            ));
        }
        self.label = email.unwrap_or_default();
        if pipe {
            let name = text(local, "full_name").or_else(|| {
                let names: Vec<_> = ["first_name", "last_name"]
                    .into_iter()
                    .filter_map(|field| text(local, field))
                    .collect();
                (!names.is_empty()).then(|| names.join(" "))
            });
            self.add("full_name", "name", push, name, text(remote, "name"));
            if !push {
                for field in ["first_name", "last_name"] {
                    self.add(field, field, false, text(local, field), text(remote, field));
                }
            }
            let existing = primary(remote, "phones");
            if push
                && remote
                    .get("phones")
                    .and_then(Value::as_array)
                    .is_none_or(|list| !list.is_empty())
            {
                self.note = Some("Existing Pipedrive phone numbers stay in place.".to_owned());
            } else {
                self.add("phone", "phones", push, text(local, "phone"), existing);
                if let Some(value) = self.patch.get_mut("phones") {
                    *value = json!([{"value":value,"primary":true}]);
                }
            }
        } else {
            for (field, key) in [
                ("first_name", "FirstName"),
                ("last_name", "LastName"),
                ("phone", "Phone"),
                ("title", "Title"),
            ] {
                self.add(field, key, push, text(local, field), text(remote, key));
            }
        }
        Ok(())
    }

    fn deal(
        &mut self,
        local: &Value,
        remote: &Value,
        pipe: bool,
        push: bool,
    ) -> Result<(), DomainError> {
        let (name, date, amount, currency) = if pipe {
            ("title", "expected_close_date", "value", "currency")
        } else {
            ("Name", "CloseDate", "Amount", "CurrencyIsoCode")
        };
        let title =
            text(remote, name).ok_or_else(|| problem("The remote deal has no readable title."))?;
        if !push && title.chars().count() > 240 {
            return Err(problem(
                "Shorten the external deal title to 240 characters or fewer.",
            ));
        }
        self.label.clone_from(&title);
        self.add("title", name, push, text(local, "title"), Some(title));
        self.add(
            "close_date",
            date,
            push,
            text(local, "close_date"),
            text(remote, date).filter(|value| value.parse::<NaiveDate>().is_ok()),
        );
        self.note = Some(
            "Amount skipped. Both records need the same explicit currency and a supported amount."
                .to_owned(),
        );
        let Some(code) = text(local, "currency").map(|code| code.to_ascii_uppercase()) else {
            return Ok(());
        };
        if !text(remote, currency).is_some_and(|value| value.eq_ignore_ascii_case(&code)) {
            return Ok(());
        }
        let decimals = match code.as_str() {
            "BHD" | "KWD" | "JOD" | "OMR" | "TND" => 3,
            "JPY" | "KRW" | "CLP" | "VND" => 0,
            "USD" | "EUR" | "CAD" | "GBP" | "AUD" | "NZD" | "CHF" | "INR" | "BRL" | "MXN"
            | "SGD" | "CNY" | "SEK" | "NOK" | "DKK" | "HKD" | "ZAR" | "PLN" | "AED" => 2,
            _ => return Ok(()),
        };
        let Some(minor) = local.get("amount").and_then(Value::as_i64) else {
            return Ok(());
        };
        let Some(other) = remote
            .get(amount)
            .and_then(|v| v.to_string().parse::<Decimal>().ok())
        else {
            return Ok(());
        };
        if other.is_sign_negative() || other.normalize().scale() > decimals {
            return Ok(());
        }
        let own = Decimal::new(minor, decimals);
        let Some(units) = other
            .checked_mul(Decimal::from(10_u64.pow(decimals)))
            .and_then(|value| value.to_i64())
        else {
            return Ok(());
        };
        let Ok(number) = own.to_string().parse::<serde_json::Number>() else {
            return Ok(());
        };
        if number.to_string().parse::<Decimal>().ok() != Some(own) {
            return Ok(());
        }
        self.note = None;
        if own != other {
            let (current, next) = if push { (other, own) } else { (own, other) };
            self.changes.push(Change {
                field: "amount".to_owned(),
                current: Some(format!("{current} {code}")),
                proposed: format!("{next} {code}"),
            });
            if push {
                self.patch.insert(amount.to_owned(), Value::Number(number));
            } else {
                self.patch.insert("amount".to_owned(), json!(units));
            }
        }
        Ok(())
    }
}

pub fn prepare(
    provider: &str,
    kind: &str,
    id: &str,
    push: bool,
    local: &Value,
    response: &Value,
) -> Result<Plan, DomainError> {
    let pipe = provider == "pipedrive";
    let remote = if pipe {
        response
            .get("data")
            .ok_or_else(|| problem("The CRM did not return a record."))?
    } else {
        response
    };
    let actual = if pipe {
        remote
            .get("id")
            .and_then(Value::as_i64)
            .map(|v| v.to_string())
    } else {
        text(remote, "Id")
    };
    let id = external_id(provider, kind, id)?;
    if actual
        .as_deref()
        .and_then(|value| external_id(provider, kind, value).ok())
        != Some(id)
        || remote.get("is_deleted") == Some(&Value::Bool(true))
        || remote.get("IsDeleted") == Some(&Value::Bool(true))
    {
        return Err(problem("The CRM record does not match the requested ID."));
    }
    let mut plan = Plan::default();
    if kind == "contact" {
        plan.contact(local, remote, pipe, push)?;
    } else {
        plan.deal(local, remote, pipe, push)?;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contacts_must_match_and_secondary_phones_are_preserved() -> Result<(), DomainError> {
        let remote = json!({"data":{"id":12,"name":"A","emails":[{"value":"a@example.test"}],"phones":[{"value":"555"}]}});
        assert!(
            prepare(
                "pipedrive",
                "contact",
                "12",
                true,
                &json!({"email":"b@example.test"}),
                &remote
            )
            .is_err()
        );
        let plan = prepare(
            "pipedrive",
            "contact",
            "12",
            true,
            &json!({"email":"a@example.test","full_name":"B","phone":"111"}),
            &remote,
        )?;
        assert_eq!(Value::Object(plan.patch), json!({"name":"B"}));
        Ok(())
    }

    #[test]
    fn opportunity_amounts_need_an_exact_currency_match() -> Result<(), DomainError> {
        let remote =
            json!({"Id":"006ABC000000123AAA","Name":"Sale","Amount":12.34,"CurrencyIsoCode":"USD"});
        for (code, expected) in [("usd", json!({"amount":1234})), ("eur", json!({}))] {
            let local = json!({"title":"Sale","currency":code,"amount":1000});
            let plan = prepare(
                "salesforce",
                "deal",
                "006ABC000000123",
                false,
                &local,
                &remote,
            )?;
            assert_eq!(Value::Object(plan.patch), expected);
        }
        Ok(())
    }

    #[test]
    fn pipedrive_deal_push_keeps_stage_and_status() -> Result<(), DomainError> {
        let remote = json!({"data":{"id":8,"title":"A","value":1,"currency":"USD","stage_id":3}});
        let local = json!({"title":"B","amount":1234,"currency":"usd","status":"won","close_date":"2030-04-03"});
        let plan = prepare("pipedrive", "deal", "8", true, &local, &remote)?;
        assert_eq!(
            Value::Object(plan.patch),
            json!({"title":"B","value":12.34,"expected_close_date":"2030-04-03"})
        );
        assert!(prepare("pipedrive", "deal", "9", true, &local, &remote).is_err());
        Ok(())
    }

    #[test]
    fn salesforce_contact_pull_skips_blank_fields() -> Result<(), DomainError> {
        let remote =
            json!({"Id":"003ABC000000123","Email":"A@example.test","Title":"Editor","Phone":null});
        let local = json!({"email":"a@example.test","phone":"555","title":"Writer"});
        let plan = prepare(
            "salesforce",
            "contact",
            "003ABC000000123",
            false,
            &local,
            &remote,
        )?;
        assert_eq!(Value::Object(plan.patch), json!({"title":"Editor"}));
        Ok(())
    }
}
