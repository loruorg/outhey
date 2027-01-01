//! The part of Stripe's REST API that selling a plan needs, and how its answers are read.
//!
//! No SDK crate: a few form-encoded `POST`s and `GET`s do not need one.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::Value;

use super::BillingError;
use crate::entitlement::{Status, Tier};

/// Sent on every request, so that a new default in Stripe cannot change a payload under a running
/// deployment.
pub const API_VERSION: &str = "2025-08-27.basil";

/// The metadata key that marks the customer portal configuration of this product.
pub const PORTAL_MARK: &str = "outhey_plans";

static CLIENTS: AtomicU64 = AtomicU64::new(0);

/// How many clients this process has made. A test uses it to prove that a self-hosted install
/// makes none.
#[must_use]
pub fn clients_constructed() -> u64 {
    CLIENTS.load(Ordering::Relaxed)
}

/// A form body. Keys repeat and nest as `a[b]`, so this is a list and not a map.
pub type Form<'a> = Vec<(&'a str, String)>;

/// `application/x-www-form-urlencoded`, the only body that Stripe accepts.
#[must_use]
pub fn encode_form(pairs: &[(&str, String)]) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        out.append_pair(key, value);
    }
    out.finish()
}

/// A configured client.
#[derive(Debug, Clone)]
pub struct Client {
    http: Arc<reqwest::Client>,
    secret: SecretString,
    base: String,
}

impl Client {
    /// Build a client for the API at `base`.
    pub fn new(secret: SecretString, base: String) -> Result<Self, BillingError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("outhey/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| BillingError::Transport(error.to_string()))?;
        CLIENTS.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            http: Arc::new(http),
            secret,
            base,
        })
    }

    /// `POST` a form. With an `idempotency_key`, a retry within 24 hours gets the first answer.
    pub async fn post(
        &self,
        path: &str,
        form: &[(&str, String)],
        idempotency_key: Option<&str>,
    ) -> Result<Value, BillingError> {
        let mut request = self
            .request(reqwest::Method::POST, path)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(encode_form(form));
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        Self::send(request).await
    }

    /// `GET` with a query.
    pub async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, BillingError> {
        let query = encode_form(query);
        let path = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
        Self::send(self.request(reqwest::Method::GET, &path)).await
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.secret.expose_secret())
            .header("Stripe-Version", API_VERSION)
    }

    async fn send(request: reqwest::RequestBuilder) -> Result<Value, BillingError> {
        let response = request
            .send()
            .await
            .map_err(|error| BillingError::Transport(error.without_url().to_string()))?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        Err(BillingError::Stripe {
            status: status.as_u16(),
            message: body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("no message")
                .to_owned(),
        })
    }
}

/// A text field.
#[must_use]
pub fn text(object: &Value, pointer: &str) -> Option<String> {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// A field that holds the ID of another object, or that object when the answer is expanded.
#[must_use]
pub fn reference(object: &Value, field: &str) -> Option<String> {
    let value = object.get(field)?;
    value
        .as_str()
        .or_else(|| value.get("id").and_then(Value::as_str))
        .map(str::to_owned)
}

/// A field with Unix seconds.
#[must_use]
pub fn instant(object: &Value, pointer: &str) -> Option<DateTime<Utc>> {
    object
        .pointer(pointer)
        .and_then(Value::as_i64)
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
}

/// The plan that a Stripe Price sells.
///
/// The metadata of the price comes first. A lookup key moves to the new price when an amount
/// changes, and the customers of the old price keep their plan.
#[must_use]
pub fn plan_of_price(price: &Value) -> Option<Tier> {
    price
        .pointer("/metadata/plan_key")
        .and_then(Value::as_str)
        .and_then(Tier::for_sale)
        .or_else(|| {
            let key = price.get("lookup_key").and_then(Value::as_str)?;
            Tier::CLOUD
                .iter()
                .copied()
                .find(|tier| tier.lookup_key() == key)
        })
}

/// One subscription, as Stripe holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// `sub_…`.
    pub id: String,
    /// `si_…`, which a change of plan names.
    pub item_id: String,
    /// Its state.
    pub status: Status,
    /// What it pays for.
    pub plan: Tier,
    /// The schedule that controls it, if one does.
    pub schedule_id: Option<String>,
    /// ISO 4217, lowercase.
    pub currency: Option<String>,
    /// Start of the period.
    pub period_start: Option<DateTime<Utc>>,
    /// End of the period.
    pub period_end: Option<DateTime<Utc>>,
    /// Whether it ends with the period.
    pub ends: bool,
}

impl Subscription {
    /// Read one subscription. `None` for one that was never paid: it gives nothing.
    ///
    /// # Errors
    ///
    /// [`BillingError::PayloadInvalid`] when it sells something that is not a plan of this
    /// instance. The caller keeps the last state instead of a guess.
    pub fn read(object: &Value) -> Result<Option<Self>, BillingError> {
        let status = match text(object, "/status").as_deref() {
            Some("trialing") => Status::Trialing,
            Some("active") => Status::Active,
            Some("past_due") => Status::PastDue,
            Some("unpaid" | "paused") => Status::Unpaid,
            Some("canceled") => Status::Canceled,
            Some("incomplete" | "incomplete_expired") => return Ok(None),
            _ => {
                return Err(BillingError::PayloadInvalid(
                    "a subscription has an unknown status",
                ));
            }
        };
        let item = object
            .pointer("/items/data/0")
            .ok_or(BillingError::PayloadInvalid("a subscription has no item"))?;
        let plan =
            item.get("price")
                .and_then(plan_of_price)
                .ok_or(BillingError::PayloadInvalid(
                    "a subscription has a price that is not a plan",
                ))?;
        Ok(Some(Self {
            id: text(object, "/id").ok_or(BillingError::PayloadInvalid("no `id`"))?,
            item_id: text(item, "/id").ok_or(BillingError::PayloadInvalid("no item `id`"))?,
            status,
            plan,
            schedule_id: reference(object, "schedule"),
            currency: text(object, "/currency"),
            period_start: instant(item, "/current_period_start"),
            period_end: instant(item, "/current_period_end"),
            ends: object.get("cancel_at_period_end") == Some(&Value::Bool(true))
                || object.get("cancel_at").is_some_and(Value::is_i64),
        }))
    }

    /// Whether it still gives its plan, or can after a payment.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(
            self.status,
            Status::Trialing | Status::Active | Status::PastDue | Status::Unpaid
        )
    }
}

/// The plan in the phase after the current one, when the schedule has another plan there.
#[must_use]
pub fn next_plan(schedule: &Value, now: Tier) -> Option<Tier> {
    let end = schedule.pointer("/current_phase/end_date")?.as_i64()?;
    schedule
        .get("phases")?
        .as_array()?
        .iter()
        .find(|phase| phase.get("start_date").and_then(Value::as_i64) == Some(end))?
        .pointer("/items/0/price")
        .and_then(plan_of_price)
        .filter(|next| *next != now)
}

/// The subscription that counts, from the list of one customer.
///
/// The best state wins, and the newest of two equal ones, because Stripe lists the newest first.
pub fn current_subscription(list: &Value) -> Result<Option<Subscription>, BillingError> {
    let data = list
        .get("data")
        .and_then(Value::as_array)
        .ok_or(BillingError::PayloadInvalid("the answer is not a list"))?;
    let mut best: Option<Subscription> = None;
    for object in data {
        let Some(found) = Subscription::read(object)? else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|current| order(found.status) < order(current.status))
        {
            best = Some(found);
        }
    }
    Ok(best)
}

const fn order(status: Status) -> u8 {
    match status {
        Status::Active | Status::Trialing => 0,
        Status::PastDue => 1,
        Status::Unpaid => 2,
        _ => 3,
    }
}

/// The ID of the one price that sells this plan for exactly its published amount.
///
/// The amount on the pricing page is the offer, so a price that differs sells nothing.
pub fn price_for(tier: Tier, list: &Value) -> Result<String, BillingError> {
    let refuse = |detail: String| BillingError::PriceUnresolvable {
        lookup_key: tier.lookup_key(),
        detail,
    };
    let data = list
        .get("data")
        .and_then(Value::as_array)
        .ok_or(BillingError::PayloadInvalid("the answer is not a list"))?;
    let [price] = data.as_slice() else {
        return Err(refuse(format!("Stripe has {} active prices", data.len())));
    };
    let charges = (
        price.get("unit_amount").and_then(Value::as_i64),
        price.get("currency").and_then(Value::as_str),
        price.pointer("/recurring/interval").and_then(Value::as_str),
        price
            .pointer("/recurring/interval_count")
            .and_then(Value::as_i64),
    );
    let published = (
        Some(i64::from(tier.monthly_cents)),
        Some("usd"),
        Some("month"),
        Some(1),
    );
    if charges != published {
        return Err(refuse(format!(
            "it charges {charges:?} and the plan costs {published:?}"
        )));
    }
    text(price, "/id").ok_or(BillingError::PayloadInvalid("a price has no `id`"))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "a unit test that cannot panic cannot fail"
)]
mod tests {
    use super::*;
    use serde_json::json;

    fn price(plan: &str) -> Value {
        json!({ "id": format!("price_{plan}"), "lookup_key": format!("{plan}_monthly_usd") })
    }

    fn subscription(id: &str, status: &str, plan: &str) -> Value {
        json!({
            "id": id, "status": status, "currency": "usd", "cancel_at_period_end": false,
            "cancel_at": null, "schedule": null,
            "items": { "data": [{
                "id": format!("si_{id}"), "price": price(plan),
                "current_period_start": 1_800_000_000, "current_period_end": 1_802_592_000,
            }] },
        })
    }

    #[test]
    fn a_form_escapes_its_keys_and_values() {
        assert_eq!(
            encode_form(&[("metadata[plan_key]", "a b&c".to_owned())]),
            "metadata%5Bplan_key%5D=a+b%26c"
        );
    }

    #[test]
    fn the_period_comes_from_the_item() {
        let read = Subscription::read(&subscription("sub_1", "active", "growth"))
            .expect("readable")
            .expect("paid");
        assert_eq!(read.plan, Tier::GROWTH);
        assert_eq!(read.item_id, "si_sub_1");
        assert_eq!(
            read.period_start,
            DateTime::from_timestamp(1_800_000_000, 0)
        );
        assert!(!read.ends);
        assert_eq!(read.schedule_id, None);
    }

    #[test]
    fn both_ways_to_cancel_are_an_end() {
        let mut object = subscription("sub_1", "active", "growth");
        object["cancel_at"] = json!(1_802_592_000);
        assert!(
            Subscription::read(&object)
                .expect("readable")
                .expect("paid")
                .ends
        );
        object["cancel_at"] = Value::Null;
        object["cancel_at_period_end"] = json!(true);
        assert!(
            Subscription::read(&object)
                .expect("readable")
                .expect("paid")
                .ends
        );
    }

    #[test]
    fn a_schedule_names_the_plan_that_follows() {
        let schedule = json!({
            "current_phase": { "start_date": 1_800_000_000, "end_date": 1_802_592_000 },
            "phases": [
                { "start_date": 1_800_000_000, "items": [{ "price": price("scale") }] },
                { "start_date": 1_802_592_000, "items": [{ "price": price("starter") }] },
            ],
        });
        assert_eq!(next_plan(&schedule, Tier::SCALE), Some(Tier::STARTER));
        assert_eq!(next_plan(&schedule, Tier::STARTER), None);
        assert_eq!(next_plan(&json!({}), Tier::SCALE), None);
    }

    #[test]
    fn an_old_price_keeps_its_plan_after_its_lookup_key_moved() {
        let old = json!({ "id": "price_old", "lookup_key": null,
                          "metadata": { "plan_key": "growth" } });
        assert_eq!(plan_of_price(&old), Some(Tier::GROWTH));
        assert_eq!(plan_of_price(&json!({ "id": "price_x" })), None);
    }

    #[test]
    fn a_price_that_is_not_a_plan_is_an_error_and_not_a_guess() {
        let mut object = subscription("sub_1", "active", "growth");
        object["items"]["data"][0]["price"] = json!({ "id": "price_other" });
        assert!(matches!(
            Subscription::read(&object),
            Err(BillingError::PayloadInvalid(_))
        ));
    }

    #[test]
    fn the_best_subscription_wins_and_an_unpaid_first_invoice_gives_nothing() {
        let list = json!({ "data": [
            subscription("sub_new", "incomplete", "scale"),
            subscription("sub_gone", "canceled", "scale"),
            subscription("sub_live", "past_due", "starter"),
        ] });
        let found = current_subscription(&list).expect("readable").expect("one");
        assert_eq!(found.id, "sub_live");
        assert!(found.is_live());
        assert_eq!(
            current_subscription(&json!({ "data": [] })).expect("readable"),
            None
        );
    }

    #[test]
    fn a_price_sells_only_for_the_published_amount() {
        let price = |amount: i64, interval: &str| {
            json!({ "data": [{ "id": "price_1", "unit_amount": amount, "currency": "usd",
                               "recurring": { "interval": interval, "interval_count": 1 } }] })
        };
        assert_eq!(
            price_for(Tier::GROWTH, &price(9_900, "month")).expect("the published price"),
            "price_1"
        );
        for wrong in [
            price(9_901, "month"),
            price(9_900, "year"),
            json!({ "data": [] }),
        ] {
            assert!(matches!(
                price_for(Tier::GROWTH, &wrong),
                Err(BillingError::PriceUnresolvable { .. })
            ));
        }
    }
}
