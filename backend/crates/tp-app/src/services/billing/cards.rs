//! Card subscriptions: checkout, the customer portal, and the state that Stripe reports.

use chrono::{DateTime, Duration, Utc};
use secrecy::ExposeSecret as _;
use serde_json::Value;
use tp_db::repo::billing as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;

use super::{
    BillingError, BillingService, Buyer, Ingest, STRIPE_EVENT_JOB, prepaid, signature, stripe,
    stripe_event_dedupe_key,
};
use crate::entitlement::{Status, Tier};

/// What applying an event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// It changed or confirmed the state of this workspace.
    For(WorkspaceId),
    /// It concerns nothing that this instance sells.
    Ignored,
}

impl BillingService {
    fn stripe(&self) -> Result<stripe::Client, BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let config = &self.ctx.config().billing;
        let secret = config
            .stripe_secret_key
            .clone()
            .ok_or(BillingError::Unconfigured {
                setting: "STRIPE_SECRET_KEY",
            })?;
        stripe::Client::new(secret, config.stripe_api_base.clone())
    }

    /// The page to which Stripe returns the browser.
    pub(super) fn billing_page(&self) -> String {
        format!("{}/app/billing", self.ctx.config().public_url_base())
    }

    // ───────────────────────────────────────────────────────────────────────
    // What a customer starts
    // ───────────────────────────────────────────────────────────────────────

    /// Open a checkout page for a first plan, and return its address.
    pub async fn checkout(
        &self,
        workspace: WorkspaceId,
        buyer: &Buyer,
        plan_key: &str,
    ) -> Result<String, BillingError> {
        let client = self.stripe()?;
        let plan = Tier::for_sale(plan_key)
            .ok_or_else(|| BillingError::UnknownPlan(plan_key.to_owned()))?;
        self.require_payer(workspace).await?;

        let customer = self.customer(&client, workspace, buyer).await?;
        // A lost webhook can hide a plan that runs, and a second one would charge twice.
        self.sync(workspace).await?;
        if let Some(row) = self.subscription_for(workspace).await? {
            if row.provider == "prepaid"
                && row
                    .current_period_end
                    .is_some_and(|end| self.ctx.now() < end)
            {
                return Err(BillingError::NotPossible(
                    "You paid for this plan in advance. You can start to pay by card when it ends.",
                ));
            }
            if row.provider == "stripe" && row.status != Status::Canceled.as_str() {
                return Err(BillingError::NotPossible(
                    "This workspace already has a plan. Change it under Billing.",
                ));
            }
        }
        Self::close_open_checkouts(&client, &customer).await?;

        let price = Self::price(&client, plan).await?;
        let page = self.billing_page();
        let tenant = workspace.as_uuid().to_string();
        let form: stripe::Form<'_> = vec![
            ("mode", "subscription".to_owned()),
            ("customer", customer),
            ("client_reference_id", tenant.clone()),
            ("line_items[0][price]", price),
            ("line_items[0][quantity]", "1".to_owned()),
            ("success_url", format!("{page}?paid=card")),
            ("cancel_url", page),
            // The page would show a converted amount, and the offer is in dollars.
            ("adaptive_pricing[enabled]", "false".to_owned()),
            ("tax_id_collection[enabled]", "true".to_owned()),
            ("customer_update[name]", "auto".to_owned()),
            ("customer_update[address]", "auto".to_owned()),
            ("metadata[workspace_id]", tenant.clone()),
            ("subscription_data[metadata][workspace_id]", tenant),
        ];
        let session = client.post("/v1/checkout/sessions", &form, None).await?;
        stripe::text(&session, "/url").ok_or(BillingError::PayloadInvalid("a page has no address"))
    }

    /// Move a running plan to another one.
    ///
    /// Returns the page on which Stripe shows the amount and asks for the confirmation: a larger plan
    /// starts at once, a smaller one at the end of the period. Returns `None` when nothing has to be
    /// confirmed, because the customer keeps the plan and only takes back a change or a cancellation.
    pub async fn change_plan(
        &self,
        workspace: WorkspaceId,
        plan_key: &str,
    ) -> Result<Option<String>, BillingError> {
        let client = self.stripe()?;
        let plan = Tier::for_sale(plan_key)
            .ok_or_else(|| BillingError::UnknownPlan(plan_key.to_owned()))?;
        let customer = self.known_customer(workspace).await?;
        let running = Self::fetch(&client, &customer)
            .await?
            .filter(stripe::Subscription::is_live)
            .ok_or(BillingError::NotPossible(
                "This workspace has no plan that runs. Choose one first.",
            ))?;

        // Stripe changes no subscription that a schedule controls.
        if let Some(schedule) = &running.schedule_id {
            let path = format!("/v1/subscription_schedules/{schedule}/release");
            client.post(&path, &[], None).await?;
        }
        if running.plan == plan {
            if running.ends {
                let path = format!("/v1/subscriptions/{}", running.id);
                let keep = ("cancel_at_period_end", "false".to_owned());
                client.post(&path, &[keep], None).await?;
            }
            self.sync(workspace).await?;
            return Ok(None);
        }

        let page = self.billing_page();
        let prefix = "flow_data[subscription_update_confirm]";
        let (subscription, item, price, quantity) = (
            format!("{prefix}[subscription]"),
            format!("{prefix}[items][0][id]"),
            format!("{prefix}[items][0][price]"),
            format!("{prefix}[items][0][quantity]"),
        );
        let form: stripe::Form<'_> = vec![
            ("customer", customer),
            ("configuration", Self::portal_configuration(&client).await?),
            ("return_url", page.clone()),
            ("flow_data[type]", "subscription_update_confirm".to_owned()),
            (&subscription, running.id),
            (&item, running.item_id),
            (&price, Self::price(&client, plan).await?),
            (&quantity, "1".to_owned()),
            ("flow_data[after_completion][type]", "redirect".to_owned()),
            (
                "flow_data[after_completion][redirect][return_url]",
                format!("{page}?paid=card"),
            ),
        ];
        Self::portal_page(&client, &form).await.map(Some)
    }

    /// The page on which a customer changes the card, reads invoices or cancels.
    pub async fn portal(&self, workspace: WorkspaceId) -> Result<String, BillingError> {
        let client = self.stripe()?;
        let form: stripe::Form<'_> = vec![
            ("customer", self.known_customer(workspace).await?),
            ("configuration", Self::portal_configuration(&client).await?),
            ("return_url", format!("{}?paid=card", self.billing_page())),
        ];
        Self::portal_page(&client, &form).await
    }

    async fn portal_page(
        client: &stripe::Client,
        form: &stripe::Form<'_>,
    ) -> Result<String, BillingError> {
        let session = client
            .post("/v1/billing_portal/sessions", form, None)
            .await?;
        stripe::text(&session, "/url").ok_or(BillingError::PayloadInvalid("a page has no address"))
    }

    /// Only the workspace that pays can change what it pays for.
    pub(super) async fn require_payer(&self, workspace: WorkspaceId) -> Result<(), BillingError> {
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if repo::plan_workspace(&mut conn, workspace).await? == workspace {
            Ok(())
        } else {
            Err(BillingError::NotPossible(
                "Another workspace pays for this one. Open that workspace to change the plan.",
            ))
        }
    }

    async fn known_customer(&self, workspace: WorkspaceId) -> Result<String, BillingError> {
        self.require_payer(workspace).await?;
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        repo::customer_of_workspace(&mut conn, workspace)
            .await?
            .ok_or(BillingError::NotPossible(
                "This workspace has not paid by card yet. Choose a plan first.",
            ))
    }

    /// The Stripe customer of a workspace. It exists before the first checkout, so each event that
    /// follows already belongs to a workspace.
    async fn customer(
        &self,
        client: &stripe::Client,
        workspace: WorkspaceId,
        buyer: &Buyer,
    ) -> Result<String, BillingError> {
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if let Some(known) = repo::customer_of_workspace(&mut conn, workspace).await? {
            return Ok(known);
        }
        drop(conn);

        let tenant = workspace.as_uuid().to_string();
        let mut form: stripe::Form<'_> = vec![("metadata[workspace_id]", tenant.clone())];
        if let Some(email) = &buyer.email {
            form.push(("email", email.clone()));
        }
        let made = client
            .post("/v1/customers", &form, Some(&format!("customer:{tenant}")))
            .await?;
        let customer =
            stripe::text(&made, "/id").ok_or(BillingError::PayloadInvalid("no customer `id`"))?;
        let live = made.get("livemode") == Some(&Value::Bool(true));
        let now = self.ctx.now();
        let stored = customer.clone();
        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let customer = stored.clone();
            Box::pin(async move {
                repo::map_stripe_object(
                    conn,
                    "customer",
                    &customer,
                    Some(workspace),
                    None,
                    live,
                    &serde_json::json!({}),
                    now,
                )
                .await
            })
        })
        .await?;
        Ok(customer)
    }

    /// Two open pages could both be paid, so a new one closes the others.
    async fn close_open_checkouts(
        client: &stripe::Client,
        customer: &str,
    ) -> Result<(), BillingError> {
        let open = client
            .get(
                "/v1/checkout/sessions",
                &[
                    ("customer", customer.to_owned()),
                    ("status", "open".to_owned()),
                    ("limit", "20".to_owned()),
                ],
            )
            .await?;
        for session in open
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = stripe::text(session, "/id") {
                client
                    .post(&format!("/v1/checkout/sessions/{id}/expire"), &[], None)
                    .await?;
            }
        }
        Ok(())
    }

    /// The price that sells a plan, or a refusal when it does not charge the published amount.
    async fn price(client: &stripe::Client, plan: Tier) -> Result<String, BillingError> {
        let found = client
            .get(
                "/v1/prices",
                &[
                    ("lookup_keys[]", plan.lookup_key()),
                    ("active", "true".to_owned()),
                    ("limit", "2".to_owned()),
                ],
            )
            .await?;
        stripe::price_for(plan, &found)
    }

    async fn portal_configuration(client: &stripe::Client) -> Result<String, BillingError> {
        let found = client
            .get(
                "/v1/billing_portal/configurations",
                &[("active", "true".to_owned()), ("limit", "100".to_owned())],
            )
            .await?;
        found
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|entry| {
                entry
                    .get("metadata")
                    .is_some_and(|data| data.get(stripe::PORTAL_MARK).is_some())
            })
            .and_then(|entry| stripe::text(entry, "/id"))
            .ok_or(BillingError::Unconfigured {
                setting: "the Stripe customer portal (run scripts/stripe-plans.mjs)",
            })
    }

    /// Compare each plan with the price that Stripe would charge.
    pub async fn check_prices(
        &self,
    ) -> Result<Vec<(Tier, Result<String, BillingError>)>, BillingError> {
        let client = self.stripe()?;
        let mut checked = Vec::new();
        for plan in Tier::CLOUD {
            checked.push((*plan, Self::price(&client, *plan).await));
        }
        Ok(checked)
    }

    // ───────────────────────────────────────────────────────────────────────
    // What Stripe reports
    // ───────────────────────────────────────────────────────────────────────

    async fn fetch(
        client: &stripe::Client,
        customer: &str,
    ) -> Result<Option<stripe::Subscription>, BillingError> {
        let list = client
            .get(
                "/v1/subscriptions",
                &[
                    ("customer", customer.to_owned()),
                    ("status", "all".to_owned()),
                    ("limit", "20".to_owned()),
                ],
            )
            .await?;
        stripe::current_subscription(&list)
    }

    /// The plan that follows at the end of the period, when the customer planned a change.
    async fn fetch_next_plan(
        client: &stripe::Client,
        running: &stripe::Subscription,
    ) -> Result<Option<Tier>, BillingError> {
        let Some(schedule) = &running.schedule_id else {
            return Ok(None);
        };
        let schedule = client
            .get(
                &format!("/v1/subscription_schedules/{schedule}"),
                &[("expand[]", "phases.items.price".to_owned())],
            )
            .await?;
        Ok(stripe::next_plan(&schedule, running.plan))
    }

    /// Work out the plan of a workspace from Stripe and from its prepaid orders, and store it.
    ///
    /// A card subscription that runs comes first. Orders that were paid in the meantime wait, and
    /// start when it ends. This can run at any time and does nothing for a workspace that never
    /// paid.
    pub async fn sync(&self, workspace: WorkspaceId) -> Result<(), BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let customer = repo::customer_of_workspace(&mut conn, workspace).await?;
        let previous = repo::get_subscription(&mut conn, workspace).await?;
        drop(conn);

        let asked_at = self.ctx.now();
        let card = match customer {
            Some(customer) => {
                self.card_state(workspace, customer, previous, asked_at)
                    .await?
            }
            None => None,
        };
        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let card = card.clone();
            Box::pin(async move {
                let card_runs = card
                    .as_ref()
                    .is_some_and(|card| card.status != Status::Canceled.as_str());
                let state = if card_runs {
                    card
                } else {
                    repo::start_plan_orders(conn, workspace, asked_at).await?;
                    let prepaid = prepaid::running(&repo::plan_orders(conn, workspace).await?);
                    match (prepaid, card) {
                        (Some(prepaid), card) if asked_at < prepaid.until || card.is_none() => {
                            Some(prepaid.subscription(workspace))
                        }
                        (None, None) => Self::without_orders(conn, workspace).await?,
                        (_, card) => card,
                    }
                };
                let Some(state) = state else {
                    return Ok(());
                };
                let Some(row) = repo::upsert_subscription(conn, &state, asked_at).await? else {
                    return Ok(());
                };
                repo::upsert_entitlement(conn, &Self::entitlement_of(&row, asked_at)).await
            })
        })
        .await?;
        Ok(())
    }

    /// The end of a prepaid plan whose every order was refunded.
    async fn without_orders(
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
    ) -> Result<Option<repo::SubscriptionUpsert>, DbError> {
        Ok(repo::get_subscription(conn, workspace)
            .await?
            .filter(|row| row.provider == "prepaid")
            .map(|row| repo::SubscriptionUpsert {
                workspace_id: workspace,
                provider: "prepaid",
                plan_key: row.plan_key,
                status: Status::Canceled.as_str().to_owned(),
                stripe_customer_id: None,
                stripe_subscription_id: None,
                currency: row.currency,
                current_period_start: row.current_period_start,
                current_period_end: row.current_period_end,
                cancel_at_period_end: false,
                grace_until: None,
                next_plan_key: None,
            }))
    }

    /// What Stripe says about the card subscription of a workspace.
    async fn card_state(
        &self,
        workspace: WorkspaceId,
        customer: String,
        previous: Option<repo::SubscriptionRow>,
        asked_at: DateTime<Utc>,
    ) -> Result<Option<repo::SubscriptionUpsert>, BillingError> {
        let client = self.stripe()?;
        let found = Self::fetch(&client, &customer).await?;
        let next_plan = match &found {
            Some(running) => Self::fetch_next_plan(&client, running).await?,
            None => None,
        };
        Ok(self
            .stored_state(workspace, customer, previous, found, asked_at)
            .map(|state| repo::SubscriptionUpsert {
                next_plan_key: next_plan.map(|plan| plan.key.to_owned()),
                ..state
            }))
    }

    /// The row to store, or `None` when there is nothing to say.
    fn stored_state(
        &self,
        workspace: WorkspaceId,
        customer: String,
        previous: Option<repo::SubscriptionRow>,
        found: Option<stripe::Subscription>,
        now: DateTime<Utc>,
    ) -> Option<repo::SubscriptionUpsert> {
        let Some(found) = found else {
            // Stripe lists the subscriptions that ended, too. One that is not in the list went away
            // with its customer.
            let gone = previous.filter(|row| row.stripe_subscription_id.is_some())?;
            return Some(repo::SubscriptionUpsert {
                workspace_id: workspace,
                provider: "stripe",
                plan_key: gone.plan_key,
                status: Status::Canceled.as_str().to_owned(),
                stripe_customer_id: Some(customer),
                stripe_subscription_id: gone.stripe_subscription_id,
                currency: gone.currency,
                current_period_start: gone.current_period_start,
                current_period_end: gone.current_period_end,
                cancel_at_period_end: false,
                grace_until: None,
                next_plan_key: None,
            });
        };
        let grace_until = matches!(found.status, Status::PastDue).then(|| {
            previous
                .filter(|row| row.status == Status::PastDue.as_str())
                .and_then(|row| row.grace_until)
                .unwrap_or_else(|| now + self.grace_period())
        });
        Some(repo::SubscriptionUpsert {
            workspace_id: workspace,
            provider: "stripe",
            plan_key: found.plan.key.to_owned(),
            status: found.status.as_str().to_owned(),
            stripe_customer_id: Some(customer),
            stripe_subscription_id: Some(found.id),
            currency: found.currency,
            current_period_start: found.period_start,
            current_period_end: found.period_end,
            cancel_at_period_end: found.ends,
            grace_until,
            next_plan_key: None,
        })
    }

    fn grace_period(&self) -> Duration {
        Duration::from_std(self.ctx.config().billing.grace_period)
            .unwrap_or_else(|_| Duration::days(7))
    }

    /// Accept a signed webhook.
    ///
    /// The signature is checked before the database is touched. The ID of the event is the key of its
    /// row, so a repeat is found there, and the job goes into the queue with the row.
    pub async fn ingest_webhook(
        &self,
        raw_body: &[u8],
        header: &str,
    ) -> Result<Ingest, BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let secret = self
            .ctx
            .config()
            .billing
            .stripe_webhook_secret
            .as_ref()
            .ok_or(BillingError::Unconfigured {
                setting: "STRIPE_WEBHOOK_SECRET",
            })?;
        let now = self.ctx.now();
        let (seconds, candidates) = signature::read_header(header)?;
        signature::verify(
            secret.expose_secret().as_bytes(),
            seconds,
            raw_body,
            &candidates,
            now,
        )?;

        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|_| BillingError::PayloadInvalid("the body is not JSON"))?;
        let id = stripe::text(&payload, "/id").ok_or(BillingError::PayloadInvalid("no `id`"))?;
        let kind =
            stripe::text(&payload, "/type").ok_or(BillingError::PayloadInvalid("no `type`"))?;
        let api_version = stripe::text(&payload, "/api_version");
        let live = payload.get("livemode") == Some(&Value::Bool(true));

        let first = scoped_transaction(self.ctx.pool(), &WorkspaceScope::system(), |conn| {
            let (id, kind, api_version, payload) = (
                id.clone(),
                kind.clone(),
                api_version.clone(),
                payload.clone(),
            );
            Box::pin(async move {
                let first = repo::insert_event(
                    conn,
                    &id,
                    &kind,
                    api_version.as_deref(),
                    live,
                    &payload,
                    now,
                )
                .await?;
                if first {
                    let job = tp_db::queue::enqueue::Enqueue::new(STRIPE_EVENT_JOB, now)
                        .deduped_on(stripe_event_dedupe_key(&id))
                        .with_payload(serde_json::json!({ "event_id": id }));
                    tp_db::queue::enqueue::enqueue(&mut *conn, &job).await?;
                }
                Ok(first)
            })
        })
        .await?;

        metrics::counter!(
            "outhey_stripe_webhook_total",
            "type" => kind,
            "result" => if first { "accepted" } else { "duplicate" },
        )
        .increment(1);
        Ok(if first {
            Ingest::Accepted
        } else {
            Ingest::Duplicate
        })
    }

    /// Apply one stored event. Two workers that get the same job apply it once.
    pub async fn process_event(&self, event_id: &str) -> Result<(), BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let now = self.ctx.now();
        let scope = WorkspaceScope::system();
        let claimed = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let id = event_id.to_owned();
            Box::pin(async move { repo::claim_event(conn, &id).await })
        })
        .await?;
        let Some(event) = claimed else {
            return Ok(());
        };

        let outcome = self.apply(&event).await;
        let (status, workspace, error) = match &outcome {
            Ok(Applied::For(workspace)) => ("processed", Some(*workspace), None),
            Ok(Applied::Ignored) => ("ignored", None, None),
            Err(error) => (
                "failed",
                None,
                Some(serde_json::json!({ "message": error.to_string() })),
            ),
        };
        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let (id, error) = (event.id.clone(), error.clone());
            Box::pin(async move {
                repo::finish_event(conn, &id, status, workspace, error.as_ref(), now).await
            })
        })
        .await?;
        outcome.map(|_| ())
    }

    async fn apply(&self, event: &repo::StripeEventRow) -> Result<Applied, BillingError> {
        let Some(object) = event.payload.0.pointer("/data/object") else {
            return Ok(Applied::Ignored);
        };
        match event.r#type.as_str() {
            "charge.dispute.created" | "charge.dispute.closed" => self.on_dispute(object).await,
            kind if kind.starts_with("invoice.") => self.on_invoice(object).await,
            kind if kind.starts_with("checkout.session.")
                || kind.starts_with("customer.subscription.") =>
            {
                let Some(workspace) = self
                    .workspace_of(stripe::reference(object, "customer"))
                    .await?
                else {
                    return Ok(Applied::Ignored);
                };
                self.sync(workspace).await?;
                Ok(Applied::For(workspace))
            }
            _ => Ok(Applied::Ignored),
        }
    }

    /// The workspace of a customer. A customer that this instance did not make belongs to none.
    async fn workspace_of(
        &self,
        customer: Option<String>,
    ) -> Result<Option<WorkspaceId>, BillingError> {
        let Some(customer) = customer else {
            return Ok(None);
        };
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        Ok(repo::workspace_for_stripe_object(&mut conn, "customer", &customer).await?)
    }

    /// Keep a copy of the invoice for the billing page, then read the subscription that it pays.
    async fn on_invoice(&self, object: &Value) -> Result<Applied, BillingError> {
        let Some(workspace) = self
            .workspace_of(stripe::reference(object, "customer"))
            .await?
        else {
            return Ok(Applied::Ignored);
        };
        // A preview of the next invoice has no ID, and a draft has no number yet.
        if let Some(id) = stripe::text(object, "/id") {
            let invoice = self
                .stripe()?
                .get(&format!("/v1/invoices/{id}"), &[])
                .await?;
            if stripe::text(&invoice, "/status").is_some_and(|status| status != "draft") {
                self.store_invoice(workspace, &id, &invoice).await?;
            }
        }
        self.sync(workspace).await?;
        Ok(Applied::For(workspace))
    }

    async fn store_invoice(
        &self,
        workspace: WorkspaceId,
        id: &str,
        invoice: &Value,
    ) -> Result<(), BillingError> {
        let now = self.ctx.now();
        let cents = |field: &str| invoice.get(field).and_then(Value::as_i64).unwrap_or(0);
        let amounts = repo::InvoiceAmounts {
            subtotal_cents: cents("subtotal"),
            tax_cents: invoice
                .get("total_taxes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|tax| tax.get("amount").and_then(Value::as_i64))
                .sum(),
            total_cents: cents("total"),
            amount_paid_cents: cents("amount_paid"),
        };
        let text = |pointer: &str| stripe::text(invoice, pointer);
        let (number, status, currency) = (
            text("/number"),
            text("/status").unwrap_or_else(|| "open".to_owned()),
            text("/currency").unwrap_or_else(|| "usd".to_owned()),
        );
        let (page, pdf) = (text("/hosted_invoice_url"), text("/invoice_pdf"));
        let period = (
            stripe::instant(invoice, "/period_start"),
            stripe::instant(invoice, "/period_end"),
        );
        let finalized = stripe::instant(invoice, "/status_transitions/finalized_at").or(Some(now));

        scoped_transaction(
            self.ctx.pool(),
            &WorkspaceScope::system_for(workspace),
            |conn| {
                let (id, number, status, currency, page, pdf, payload) = (
                    id.to_owned(),
                    number.clone(),
                    status.clone(),
                    currency.clone(),
                    page.clone(),
                    pdf.clone(),
                    invoice.clone(),
                );
                Box::pin(async move {
                    repo::upsert_invoice(
                        conn,
                        workspace,
                        &id,
                        number.as_deref(),
                        &status,
                        &currency,
                        amounts,
                        period,
                        (page.as_deref(), pdf.as_deref()),
                        finalized,
                        &payload,
                        now,
                    )
                    .await
                })
            },
        )
        .await?;
        Ok(())
    }

    /// Stop a workspace while its card payment is disputed.
    ///
    /// A dispute often means a stolen card or a stolen account, and both must not send. A dispute
    /// that is won lifts the stop. One that is lost keeps it.
    async fn on_dispute(&self, object: &Value) -> Result<Applied, BillingError> {
        let Some(charge) = stripe::reference(object, "charge") else {
            return Ok(Applied::Ignored);
        };
        let charge = self
            .stripe()?
            .get(&format!("/v1/charges/{charge}"), &[])
            .await?;
        let Some(workspace) = self
            .workspace_of(stripe::reference(&charge, "customer"))
            .await?
        else {
            return Ok(Applied::Ignored);
        };

        let now = self.ctx.now();
        let over = matches!(
            stripe::text(object, "/status").as_deref(),
            Some("won" | "warning_closed" | "prevented")
        );
        let suspended = (!over).then_some(now);
        scoped_transaction(
            self.ctx.pool(),
            &WorkspaceScope::system_for(workspace),
            |conn| {
                Box::pin(async move {
                    if let Some(row) = repo::set_suspended(conn, workspace, suspended, now).await? {
                        repo::upsert_entitlement(conn, &Self::entitlement_of(&row, now)).await?;
                    }
                    Ok::<(), DbError>(())
                })
            },
        )
        .await?;
        tracing::warn!(
            workspace = %workspace.as_uuid(),
            suspended = suspended.is_some(),
            "a card dispute changed the state of a workspace"
        );
        Ok(Applied::For(workspace))
    }
}
