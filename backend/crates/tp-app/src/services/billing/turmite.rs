//! The part of a Turmite server's API that selling a plan for crypto needs: open a payment page for
//! an order, and read a payment back.
//!
//! Its webhook is only a hint, so no secret for it exists here. What counts is the payment as the
//! server answers it to the API key.

use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::BillingError;

/// The states of a payment that change a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The money arrived.
    Finished,
    /// The operator sent it back.
    Refunded,
    /// Nothing that counts yet, or nothing that ever will.
    Open,
}

/// A payment, as the server answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    /// Its state now.
    pub state: State,
    /// The order it pays. `None` when another system made the payment.
    pub order: Option<Uuid>,
    /// The price in US cents. `None` for another currency.
    pub cents: Option<i32>,
}

/// One payment page for one order.
#[derive(Debug)]
pub struct Invoice<'a> {
    /// The order number.
    pub order: Uuid,
    /// The price, in US cents.
    pub cents: i32,
    /// What the customer buys.
    pub what: &'a str,
    /// Where the server announces a change.
    pub webhook: &'a str,
    /// Where the browser goes after the payment.
    pub done: &'a str,
    /// Where the browser goes without one.
    pub back: &'a str,
}

/// A client for one project on the server.
#[derive(Debug)]
pub struct Turmite {
    http: reqwest::Client,
    base: Url,
    key: SecretString,
}

impl Turmite {
    /// Build the client. Nothing is contacted here.
    pub fn new(base: Url, key: SecretString) -> Result<Self, BillingError> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("outhey/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| BillingError::Transport(error.to_string()))?;
        Ok(Self { http, base, key })
    }

    /// Open a payment page and return its address.
    pub async fn invoice(&self, invoice: &Invoice<'_>) -> Result<String, BillingError> {
        let body = json!({
            "price_amount": dollars(invoice.cents),
            "price_currency": "usd",
            "order_id": invoice.order,
            "order_description": invoice.what,
            "ipn_callback_url": invoice.webhook,
            "success_url": invoice.done,
            "cancel_url": invoice.back,
        });
        let made = self
            .send(self.http.post(self.url("v1/invoice")?).json(&body))
            .await?;
        made.as_ref()
            .and_then(|answer| answer.get("invoice_url"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(BillingError::PayloadInvalid("an invoice has no page"))
    }

    /// The payment now, or `None` when this project has no such payment.
    pub async fn payment(&self, id: u64) -> Result<Option<Payment>, BillingError> {
        let request = self.http.get(self.url(&format!("v1/payment/{id}"))?);
        Ok(self.send(request).await?.as_ref().map(read))
    }

    fn url(&self, path: &str) -> Result<Url, BillingError> {
        self.base
            .join(path)
            .map_err(|_| BillingError::Unconfigured {
                setting: "TURMITE_URL",
            })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Option<Value>, BillingError> {
        let response = request
            .header("x-api-key", self.key.expose_secret())
            .send()
            .await
            .map_err(|error| BillingError::Transport(error.without_url().to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(Some(body));
        }
        Err(BillingError::Turmite {
            status: status.as_u16(),
            message: body
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("no message")
                .to_owned(),
        })
    }
}

fn read(body: &Value) -> Payment {
    let text = |field: &str| body.get(field).and_then(Value::as_str);
    Payment {
        state: match text("payment_status") {
            Some("finished") => State::Finished,
            Some("refunded") => State::Refunded,
            _ => State::Open,
        },
        order: text("order_id").and_then(|order| order.parse().ok()),
        cents: text("price_currency")
            .filter(|currency| currency.eq_ignore_ascii_case("usd"))
            .and_then(|_| body.get("price_amount"))
            .and_then(|amount| match amount {
                Value::String(amount) => cents(amount),
                Value::Number(amount) => cents(&amount.to_string()),
                _ => None,
            }),
    }
}

/// `4950` as `49.50`.
fn dollars(cents: i32) -> String {
    format!("{}.{:02}", cents.div_euclid(100), cents.rem_euclid(100))
}

/// `49`, `49.5` and `49.50` as cents. `None` for a part of a cent or for no amount.
fn cents(dollars: &str) -> Option<i32> {
    let (whole, part) = dollars.split_once('.').unwrap_or((dollars, ""));
    let part = part.trim_end_matches('0');
    if part.len() > 2 || !part.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let part: i32 = format!("{part:0<2}").parse().ok()?;
    i32::try_from(whole.parse::<u32>().ok()?)
        .ok()?
        .checked_mul(100)?
        .checked_add(part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_whole_cents() {
        assert_eq!(dollars(4_505), "45.05");
        for (text, expected) in [
            ("45", Some(4_500)),
            ("45.0", Some(4_500)),
            ("45.5", Some(4_550)),
            ("45.05", Some(4_505)),
            ("45.005", None),
            ("-1", None),
            ("", None),
        ] {
            assert_eq!(cents(text), expected, "{text}");
        }
    }

    #[test]
    fn only_a_finished_or_refunded_payment_counts() {
        let order = Uuid::from_u128(7);
        let body = |status: &str| {
            json!({ "payment_status": status, "price_amount": 45.0, "price_currency": "usd",
                    "order_id": order.to_string() })
        };
        assert_eq!(
            read(&body("finished")),
            Payment {
                state: State::Finished,
                order: Some(order),
                cents: Some(4_500)
            }
        );
        assert_eq!(read(&body("refunded")).state, State::Refunded);
        for status in ["waiting", "confirming", "partially_paid", "expired"] {
            assert_eq!(read(&body(status)).state, State::Open, "{status}");
        }
        assert_eq!(
            read(&json!({ "price_amount": 45, "price_currency": "eur" })).cents,
            None
        );
    }
}
