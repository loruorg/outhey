//! Plans from the first payment to the end, against an imitation of Stripe and of Turmite.
//!
//! The service runs as a login role without `BYPASSRLS`, like a hardened deployment, so each test
//! also proves the row policies of the billing tables.

#![cfg(feature = "billing")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tp_app::AppCtx;
use tp_app::config::TurmiteConfig;
use tp_app::entitlement::{Banner, Status};
use tp_app::services::audit::RequestMeta;
use tp_app::services::billing::{BillingError, BillingService, Buyer, Ingest, signature};
use tp_app::services::workspace::WorkspaceService;
use tp_db::WorkspaceScope;
use tp_domain::clock::TestClock;
use tp_domain::ids::{UserId, WorkspaceId};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const SECRET: &str = "whsec_not_a_real_secret";

fn start() -> DateTime<Utc> {
    "2027-01-10T08:00:00Z".parse().expect("an instant")
}

/// What the two services hold. A test changes it and then lets the product look.
#[derive(Default)]
struct Shop {
    subscriptions: Vec<Value>,
    schedules: HashMap<String, Value>,
    invoices: HashMap<String, Value>,
    open_sessions: Vec<String>,
    payments: HashMap<u64, Value>,
    /// Every `POST`, as its path and its body.
    posts: Vec<(String, String)>,
}

impl Shop {
    fn posted(&self, path: &str) -> Vec<&str> {
        self.posts
            .iter()
            .filter(|(found, _)| found == path)
            .map(|(_, body)| body.as_str())
            .collect()
    }
}

#[derive(Clone, Default)]
struct Services(Arc<Mutex<Shop>>);

fn list(data: &[Value]) -> Value {
    json!({ "object": "list", "data": data })
}

fn price(plan: &str) -> Value {
    let amount = match plan {
        "starter" => 4_500,
        "growth" => 9_900,
        _ => 32_900,
    };
    json!({
        "id": format!("price_{plan}"), "lookup_key": format!("{plan}_monthly_usd"),
        "unit_amount": amount, "currency": "usd",
        "recurring": { "interval": "month", "interval_count": 1 },
    })
}

impl Respond for Services {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut shop = self.0.lock().unwrap();
        let path = request.url.path().to_owned();
        let query: HashMap<String, String> = request.url.query_pairs().into_owned().collect();
        if request.method.as_str() == "POST" {
            let body = String::from_utf8_lossy(&request.body).into_owned();
            shop.posts.push((path.clone(), body));
        }
        let last = path.rsplit('/').next().unwrap_or_default().to_owned();
        let answer = match path.as_str() {
            "/v1/customers" => json!({ "id": format!("cus_{}", uuid::Uuid::now_v7().simple()) }),
            "/v1/subscriptions" => list(&shop.subscriptions),
            "/v1/prices" => list(&[price(
                query["lookup_keys[]"].trim_end_matches("_monthly_usd"),
            )]),
            "/v1/checkout/sessions" if request.method.as_str() == "POST" => {
                json!({ "id": "cs_1", "url": "https://checkout.example/cs_1" })
            }
            "/v1/checkout/sessions" => list(
                &shop
                    .open_sessions
                    .iter()
                    .map(|id| json!({ "id": id }))
                    .collect::<Vec<_>>(),
            ),
            "/v1/billing_portal/configurations" => list(&[
                json!({ "id": "bpc_other", "metadata": {} }),
                json!({ "id": "bpc_ours", "metadata": { "outhey_plans": "1" } }),
            ]),
            "/v1/billing_portal/sessions" => json!({ "url": "https://portal.example/1" }),
            "/v1/charges/ch_1" => json!({ "id": "ch_1", "customer": query_customer(&shop) }),
            "/v1/invoice" => json!({ "invoice_url": "https://pay.example/1" }),
            _ if path.starts_with("/v1/subscription_schedules/") => shop
                .schedules
                .get(&last)
                .cloned()
                .unwrap_or_else(|| json!({})),
            _ if path.starts_with("/v1/invoices/") => shop.invoices[&last].clone(),
            _ if path.starts_with("/v1/payment/") => {
                match shop.payments.get(&last.parse().unwrap_or(0)) {
                    Some(payment) => payment.clone(),
                    None => return ResponseTemplate::new(404),
                }
            }
            _ => json!({}),
        };
        ResponseTemplate::new(200).set_body_json(answer)
    }
}

/// The customer of the first subscription, for a charge that a dispute names.
fn query_customer(shop: &Shop) -> Value {
    shop.subscriptions
        .first()
        .map_or(Value::Null, |sub| sub["customer"].clone())
}

/// One customer of the product and the two services behind it.
struct Lab {
    ctx: AppCtx,
    clock: Arc<TestClock>,
    owner_pool: PgPool,
    services: Services,
    _server: MockServer,
    workspace: WorkspaceId,
    user: UserId,
}

impl Lab {
    async fn open(label: &str) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let services = Services::default();
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(services.clone())
            .mount(&server)
            .await;

        let dsn = common::require_database_url();
        let owner_pool = PgPool::connect(&dsn).await.expect("the test database");
        let app_dsn = common::restricted_probe_dsn(&owner_pool, &dsn)
            .await
            .expect("a login role without BYPASSRLS");
        let clock = Arc::new(TestClock::at(start()));
        let base = server.uri();
        let ctx = common::TestCtx::on(app_dsn)
            .with_config(|config| {
                config.billing.enabled = true;
                config.billing.stripe_secret_key = Some(SecretString::from("sk_test_none"));
                config.billing.stripe_webhook_secret = Some(SecretString::from(SECRET));
                config.billing.stripe_api_base.clone_from(&base);
                config.billing.turmite = Some(TurmiteConfig {
                    url: format!("{base}/").parse().expect("an address"),
                    api_key: SecretString::from("tm_none"),
                });
            })
            .with_clock(clock.clone())
            .build();
        let customer = common::register_owner(&ctx, label).await;
        Self {
            workspace: customer.workspace_id,
            user: customer.user.id,
            ctx,
            clock,
            owner_pool,
            services,
            _server: server,
        }
    }

    fn billing(&self) -> BillingService {
        BillingService::new(self.ctx.clone())
    }

    fn shop(&self) -> std::sync::MutexGuard<'_, Shop> {
        self.services.0.lock().unwrap()
    }

    async fn state(&self, workspace: WorkspaceId) -> tp_app::services::billing::PlanState {
        self.billing()
            .state(&WorkspaceScope::system_for(workspace), workspace)
            .await
            .expect("the state reads")
    }

    async fn checkout(&self, plan: &str) -> Result<String, BillingError> {
        let buyer = Buyer {
            email: Some("buyer@example.test".to_owned()),
        };
        self.billing().checkout(self.workspace, &buyer, plan).await
    }

    async fn customer(&self) -> String {
        sqlx::query_scalar(
            "select stripe_id from stripe_object_map \
              where workspace_id = $1 and object_type = 'customer'",
        )
        .bind(self.workspace.as_uuid())
        .fetch_one(&self.owner_pool)
        .await
        .expect("the customer exists before the first payment")
    }

    /// Let Stripe hold one subscription, in a period that starts now.
    async fn subscribe(&self, status: &str, plan: &str) {
        let customer = self.customer().await;
        let from = tp_domain::clock::Clock::now(&*self.clock);
        self.shop().subscriptions = vec![json!({
            "id": format!("sub_{}", self.workspace.as_uuid().simple()),
            "customer": customer, "status": status, "currency": "usd",
            "cancel_at_period_end": false, "cancel_at": null, "schedule": null,
            "items": { "data": [{
                "id": "si_1", "price": price(plan),
                "current_period_start": from.timestamp(),
                "current_period_end": (from + Duration::days(31)).timestamp(),
            }] },
        })];
    }

    /// Deliver a signed event and run its job.
    async fn event(&self, kind: &str, object: Value) -> Ingest {
        let id = format!("evt_{}", uuid::Uuid::now_v7().simple());
        let body = json!({ "id": id, "type": kind, "data": { "object": object } }).to_string();
        self.deliver(&body).await.expect("a signed event");
        self.billing().process_event(&id).await.expect("applied");
        self.deliver(&body).await.expect("a repeat is no error")
    }

    async fn deliver(&self, body: &str) -> Result<Ingest, BillingError> {
        let at = tp_domain::clock::Clock::now(&*self.clock).timestamp();
        let signed = signature::sign(SECRET.as_bytes(), at, body.as_bytes());
        self.billing()
            .ingest_webhook(body.as_bytes(), &format!("t={at},v1={signed}"))
            .await
    }

    /// Buy a first plan: the checkout, the payment, and the news of it.
    async fn buy(&self, plan: &str) {
        self.checkout(plan).await.expect("a page");
        self.subscribe("active", plan).await;
        let customer = self.customer().await;
        self.event(
            "checkout.session.completed",
            json!({ "customer": customer }),
        )
        .await;
    }

    /// Pay the last crypto order.
    async fn pay(&self, payment: u64, status: &str) {
        let (order, cents): (uuid::Uuid, i32) = sqlx::query_as(
            "select id, amount_cents from plan_order where workspace_id = $1 \
              order by created_at desc, id desc limit 1",
        )
        .bind(self.workspace.as_uuid())
        .fetch_one(&self.owner_pool)
        .await
        .expect("an order");
        self.shop().payments.insert(
            payment,
            json!({
                "payment_id": payment, "payment_status": status, "order_id": order,
                "price_amount": f64::from(cents) / 100.0, "price_currency": "usd",
            }),
        );
        self.settle(payment).await;
    }

    async fn settle(&self, payment: u64) {
        self.billing()
            .settle_payment(payment)
            .await
            .expect("the payment is read");
    }

    async fn new_workspace(&self, name: &str) -> Result<WorkspaceId, String> {
        WorkspaceService::new(self.ctx.clone())
            .create(
                self.user,
                "owner",
                name,
                Some("UTC"),
                &RequestMeta::default(),
            )
            .await
            .map(|row| row.id)
            .map_err(|error| format!("{error:?}"))
    }

    async fn sends(&self, workspace: WorkspaceId) -> Result<(), BillingError> {
        let mut conn = WorkspaceScope::system_for(workspace)
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        let now = tp_domain::clock::Clock::now(&*self.clock);
        tp_app::entitlement::enforce::sends(&mut conn, true, workspace, now, 1)
            .await
            .map(|_| ())
    }

    async fn sent(&self, workspace: WorkspaceId, emails: i64) {
        self.billing()
            .record(
                &WorkspaceScope::system_for(workspace),
                workspace,
                tp_app::entitlement::Metric::EmailsSent,
                emails,
            )
            .await
            .expect("the counter writes");
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_new_workspace_can_send_after_its_first_payment_and_not_before() {
    let lab = Lab::open("firstplan").await;
    let before = lab.state(lab.workspace).await;
    assert_eq!(before.resolved.status, Status::None);
    assert!(matches!(
        lab.sends(lab.workspace).await,
        Err(BillingError::ReadOnly)
    ));
    let scope = WorkspaceScope::system_for(lab.workspace);
    assert!(matches!(
        lab.billing().require_plan(&scope, lab.workspace).await,
        Err(BillingError::ReadOnly)
    ));

    lab.shop().open_sessions = vec!["cs_old".to_owned()];
    let page = lab.checkout("growth").await.expect("a page");
    assert_eq!(page, "https://checkout.example/cs_1");
    {
        let shop = lab.shop();
        assert_eq!(shop.posted("/v1/checkout/sessions/cs_old/expire").len(), 1);
        let form = shop.posted("/v1/checkout/sessions")[0].to_owned();
        for expected in [
            "mode=subscription",
            "line_items%5B0%5D%5Bprice%5D=price_growth",
            "customer=cus_",
        ] {
            assert!(form.contains(expected), "{expected} in {form}");
        }
        for absent in ["trial", "discount", "promotion"] {
            assert!(!form.contains(absent), "{absent} in {form}");
        }
    }
    assert!(matches!(
        lab.sends(lab.workspace).await,
        Err(BillingError::ReadOnly)
    ));

    lab.subscribe("active", "growth").await;
    let customer = lab.customer().await;
    let repeat = lab
        .event(
            "checkout.session.completed",
            json!({ "customer": customer }),
        )
        .await;
    assert_eq!(repeat, Ingest::Duplicate);

    let after = lab.state(lab.workspace).await;
    assert_eq!(after.resolved.plan_key, "growth");
    assert_eq!(after.resolved.limits.monthly_sends, Some(100_000));
    assert_eq!(after.resolved.limits.stored_leads, Some(30_000));
    lab.sends(lab.workspace).await.expect("the plan sends");
    lab.billing()
        .require_plan(&scope, lab.workspace)
        .await
        .expect("the plan is active");

    assert!(matches!(
        lab.checkout("scale").await,
        Err(BillingError::NotPossible(_))
    ));
    assert_eq!(
        lab.shop().posted("/v1/customers").len(),
        1,
        "one workspace is one customer"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_checkout_finds_a_plan_whose_webhook_was_lost() {
    let lab = Lab::open("lostnews").await;
    lab.checkout("starter").await.expect("a page");
    lab.subscribe("active", "starter").await;
    assert!(matches!(
        lab.checkout("starter").await,
        Err(BillingError::NotPossible(_))
    ));
    assert_eq!(lab.state(lab.workspace).await.resolved.plan_key, "starter");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_unsigned_event_changes_nothing() {
    let lab = Lab::open("unsigned").await;
    let at = start().timestamp();
    let refused = lab
        .billing()
        .ingest_webhook(b"{}", &format!("t={at},v1=00"))
        .await;
    assert!(matches!(refused, Err(BillingError::SignatureInvalid(_))));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_larger_plan_starts_at_once_and_a_smaller_one_waits() {
    let lab = Lab::open("changes").await;
    lab.buy("growth").await;

    let page = lab
        .billing()
        .change_plan(lab.workspace, "scale")
        .await
        .expect("a page");
    assert_eq!(page.as_deref(), Some("https://portal.example/1"));
    let form = lab.shop().posted("/v1/billing_portal/sessions")[0].to_owned();
    for expected in [
        "bpc_ours",
        "subscription_update_confirm",
        "price_scale",
        "si_1",
    ] {
        assert!(form.contains(expected), "{expected} in {form}");
    }
    lab.subscribe("active", "scale").await;
    lab.billing().sync(lab.workspace).await.expect("read again");
    assert_eq!(lab.state(lab.workspace).await.resolved.plan_key, "scale");

    // The customer confirmed a smaller plan: Stripe holds a schedule for the end of the period.
    {
        let mut shop = lab.shop();
        shop.subscriptions[0]["schedule"] = json!("sub_sched_1");
        shop.schedules.insert(
            "sub_sched_1".to_owned(),
            json!({
                "current_phase": { "start_date": 1, "end_date": 2 },
                "phases": [
                    { "start_date": 1, "items": [{ "price": price("scale") }] },
                    { "start_date": 2, "items": [{ "price": price("starter") }] },
                ],
            }),
        );
    }
    lab.billing().sync(lab.workspace).await.expect("read again");
    let waiting = lab.state(lab.workspace).await;
    assert_eq!(waiting.resolved.plan_key, "scale", "the paid period stays");
    let next = waiting.subscription.expect("a subscription").next_plan_key;
    assert_eq!(next.as_deref(), Some("starter"));

    // To keep the plan drops the schedule and needs no page.
    let kept = lab
        .billing()
        .change_plan(lab.workspace, "scale")
        .await
        .expect("no page");
    assert_eq!(kept, None);
    assert_eq!(
        lab.shop()
            .posted("/v1/subscription_schedules/sub_sched_1/release")
            .len(),
        1
    );

    // The same choice takes back a cancellation.
    {
        let mut shop = lab.shop();
        shop.subscriptions[0]["schedule"] = Value::Null;
        shop.subscriptions[0]["cancel_at_period_end"] = json!(true);
    }
    lab.billing().sync(lab.workspace).await.expect("read again");
    let ends = lab.state(lab.workspace).await.subscription.expect("a row");
    assert!(ends.cancel_at_period_end);
    let kept = lab.billing().change_plan(lab.workspace, "scale").await;
    assert_eq!(kept.expect("no page"), None);
    let path = format!("/v1/subscriptions/sub_{}", lab.workspace.as_uuid().simple());
    assert_eq!(lab.shop().posted(&path), ["cancel_at_period_end=false"]);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_failed_payment_has_one_grace_period() {
    let lab = Lab::open("dunning").await;
    lab.buy("starter").await;
    lab.subscribe("past_due", "starter").await;
    lab.billing().sync(lab.workspace).await.expect("read again");
    let first = lab.state(lab.workspace).await.resolved;
    assert_eq!(first.banner, Some(Banner::PaymentFailed));
    assert!(first.may_write());
    assert_eq!(first.grace_until, Some(start() + Duration::days(7)));

    lab.clock.advance(Duration::days(3));
    lab.billing().sync(lab.workspace).await.expect("read again");
    let later = lab.state(lab.workspace).await.resolved;
    assert_eq!(
        later.grace_until, first.grace_until,
        "a second failure must not start the seven days again"
    );

    lab.clock.advance(Duration::days(4));
    let over = lab.state(lab.workspace).await.resolved;
    assert!(!over.may_write());

    lab.subscribe("active", "starter").await;
    lab.billing().sync(lab.workspace).await.expect("read again");
    assert!(lab.state(lab.workspace).await.resolved.may_write());
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_dispute_stops_a_workspace_until_it_is_won() {
    let lab = Lab::open("dispute").await;
    lab.buy("growth").await;
    lab.event(
        "charge.dispute.created",
        json!({ "id": "dp_1", "charge": "ch_1", "status": "needs_response" }),
    )
    .await;
    assert!(!lab.state(lab.workspace).await.resolved.may_write());

    lab.billing().sync(lab.workspace).await.expect("read again");
    let still = lab.state(lab.workspace).await.resolved;
    assert!(!still.may_write(), "a paid subscription does not lift it");
    assert_eq!(still.banner, Some(Banner::DisputeSuspended));

    lab.event(
        "charge.dispute.closed",
        json!({ "id": "dp_1", "charge": "ch_1", "status": "won" }),
    )
    .await;
    assert!(lab.state(lab.workspace).await.resolved.may_write());
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_cancelled_plan_ends_and_an_invoice_is_kept() {
    let lab = Lab::open("ended").await;
    lab.buy("growth").await;
    let customer = lab.customer().await;
    let invoice = format!("in_{}", uuid::Uuid::now_v7().simple());
    lab.shop().invoices.insert(
        invoice.clone(),
        json!({
            "id": invoice, "status": "paid", "number": "OUT-1", "currency": "usd",
            "subtotal": 9_900, "total": 9_900, "amount_paid": 9_900, "total_taxes": [],
            "hosted_invoice_url": "https://invoice.example/1",
        }),
    );
    // The event is old news: it says `open`, and the invoice is paid by now.
    lab.event(
        "invoice.finalized",
        json!({ "id": invoice, "customer": customer, "status": "open" }),
    )
    .await;
    let scope = WorkspaceScope::system_for(lab.workspace);
    let invoices = lab
        .billing()
        .invoices(&scope, lab.workspace, 10)
        .await
        .expect("the invoices");
    assert_eq!(invoices.len(), 1);
    assert_eq!(
        (invoices[0].status.as_str(), invoices[0].total_cents),
        ("paid", 9_900)
    );

    lab.subscribe("canceled", "growth").await;
    lab.event(
        "customer.subscription.deleted",
        json!({ "id": "sub_1", "customer": customer }),
    )
    .await;
    let ended = lab.state(lab.workspace).await.resolved;
    assert_eq!(ended.status, Status::Canceled);
    assert!(!ended.may_write());
    lab.checkout("starter").await.expect("a new plan can start");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn client_workspaces_share_one_plan_and_its_emails() {
    let lab = Lab::open("agency").await;
    let refused = lab.new_workspace("Too early").await.expect_err("no plan");
    assert!(refused.contains("active plan"), "{refused}");

    lab.buy("growth").await;
    let client = lab.new_workspace("First client").await.expect("room");
    let covered = lab.state(client).await;
    assert!(covered.covered);
    assert_eq!(covered.resolved.plan_key, "growth");
    assert!(matches!(
        lab.billing()
            .checkout(client, &Buyer::default(), "scale")
            .await,
        Err(BillingError::NotPossible(_))
    ));

    lab.sent(lab.workspace, 60_000).await;
    lab.sent(client, 40_000).await;
    let usage = lab
        .billing()
        .usage(&WorkspaceScope::system_for(client), client)
        .await
        .expect("the usage");
    assert_eq!(usage.emails.used, 100_000);
    assert_eq!(usage.workspaces.used, 2);
    for workspace in [lab.workspace, client] {
        assert!(matches!(
            lab.sends(workspace).await,
            Err(BillingError::QuotaExceeded { .. })
        ));
    }

    lab.clock.advance(Duration::days(32));
    lab.sends(client).await.expect("the next period has room");

    for number in 2..=4 {
        lab.new_workspace(&format!("Client {number}"))
            .await
            .expect("room for five");
    }
    let full = lab.new_workspace("One too many").await.expect_err("full");
    assert!(full.contains("quota_exceeded"), "{full}");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn another_customer_sees_nothing_of_a_plan() {
    let lab = Lab::open("mine").await;
    lab.buy("growth").await;
    let other = common::register_owner(&lab.ctx, "theirs").await;
    assert_eq!(
        lab.state(other.workspace_id).await.resolved.status,
        Status::None
    );
    let mut conn = WorkspaceScope::system_for(other.workspace_id)
        .acquire(lab.ctx.pool())
        .await
        .expect("a connection");
    for table in ["workspace_subscription", "entitlement", "plan_usage"] {
        let seen: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "select count(*) from {table} where workspace_id = $1"
        )))
        .bind(lab.workspace.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .expect("a count");
        assert_eq!(seen, 0, "{table}");
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn months_that_are_paid_with_crypto_start_renew_grow_and_end() {
    let lab = Lab::open("crypto").await;
    let billing = lab.billing();
    let page = billing
        .buy_months(lab.workspace, "starter", 3)
        .await
        .expect("a page");
    assert_eq!(page, "https://pay.example/1");
    assert!(
        lab.shop().posted("/v1/invoice")[0].contains(r#""price_amount":"135.00""#),
        "three months at 45 dollars"
    );
    lab.pay(11, "confirming").await;
    assert_eq!(lab.state(lab.workspace).await.resolved.status, Status::None);
    lab.pay(11, "finished").await;
    lab.settle(11).await;
    let first = lab.state(lab.workspace).await;
    assert_eq!(first.resolved.plan_key, "starter");
    let end = first.subscription.expect("a row").current_period_end;
    assert_eq!(
        end,
        Some("2027-04-10T08:00:00Z".parse().expect("an instant"))
    );

    // An upgrade keeps the end and costs the difference for each month that is left.
    lab.clock.advance(Duration::days(40));
    billing
        .buy_months(lab.workspace, "growth", 12)
        .await
        .expect("a page");
    assert!(lab.shop().posted("/v1/invoice")[1].contains(r#""price_amount":"108.00""#));
    lab.pay(12, "finished").await;
    let larger = lab.state(lab.workspace).await;
    assert_eq!(larger.resolved.plan_key, "growth");
    assert_eq!(larger.subscription.expect("a row").current_period_end, end);
    assert!(matches!(
        billing.buy_months(lab.workspace, "starter", 1).await,
        Err(BillingError::NotPossible(_))
    ));
    assert!(matches!(
        lab.checkout("growth").await,
        Err(BillingError::NotPossible(_))
    ));

    // A refund takes back what its order gave and nothing else.
    lab.pay(12, "refunded").await;
    let back = lab.state(lab.workspace).await;
    assert_eq!(back.resolved.plan_key, "starter");
    assert!(back.resolved.may_write());

    lab.clock.advance(Duration::days(60));
    let over = lab.state(lab.workspace).await.resolved;
    assert_eq!(
        over.status,
        Status::Canceled,
        "nobody has to report the end"
    );
    assert!(!over.may_write());
    lab.checkout("growth").await.expect("a card can follow");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_wrong_amount_and_an_invented_payment_give_nothing() {
    let lab = Lab::open("wrongpay").await;
    lab.billing()
        .buy_months(lab.workspace, "scale", 1)
        .await
        .expect("a page");
    lab.settle(404).await;
    lab.pay(21, "confirming").await;
    {
        let mut shop = lab.shop();
        let payment = shop.payments.get_mut(&21).expect("a payment");
        payment["payment_status"] = json!("finished");
        payment["price_amount"] = json!(1);
    }
    lab.settle(21).await;
    assert_eq!(lab.state(lab.workspace).await.resolved.status, Status::None);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_order_that_is_paid_beside_a_card_waits_for_its_end() {
    let lab = Lab::open("beside").await;
    lab.billing()
        .buy_months(lab.workspace, "growth", 1)
        .await
        .expect("a page");
    lab.buy("starter").await;
    lab.pay(31, "finished").await;
    assert_eq!(lab.state(lab.workspace).await.resolved.plan_key, "starter");
    assert!(matches!(
        lab.billing().buy_months(lab.workspace, "growth", 1).await,
        Err(BillingError::NotPossible(_))
    ));

    lab.clock.advance(Duration::days(31));
    lab.subscribe("canceled", "starter").await;
    lab.billing().sync(lab.workspace).await.expect("read again");
    let next = lab.state(lab.workspace).await;
    assert_eq!(next.resolved.plan_key, "growth");
    assert!(next.resolved.may_write());
    assert_eq!(
        next.subscription.expect("a row").current_period_end,
        Some("2027-03-10T08:00:00Z".parse().expect("an instant")),
        "the month starts when the card plan ends"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn limits_that_the_operator_set_survive_a_sync() {
    let lab = Lab::open("override").await;
    lab.checkout("starter").await.expect("a page");
    sqlx::query(
        "insert into entitlement (workspace_id, plan_key, status, source) \
         values ($1, 'self_hosted', 'self_hosted', 'override')",
    )
    .bind(lab.workspace.as_uuid())
    .execute(&lab.owner_pool)
    .await
    .expect("the operator writes");
    lab.subscribe("canceled", "starter").await;
    lab.billing().sync(lab.workspace).await.expect("read again");
    let state = lab.state(lab.workspace).await.resolved;
    assert!(state.may_write() && state.limits.is_unlimited());
    lab.sends(lab.workspace).await.expect("no limit");
}
