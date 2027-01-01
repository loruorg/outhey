//! Months that are bought in advance with crypto. Nothing renews them, so the owner gets a reminder
//! before the end.
//!
//! The paid orders are the source: [`running`] works out the plan and its end from them each time. A
//! refund removes its order, and the rest still gives the correct state.

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::billing as repo;
use tp_db::scoped_transaction;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::WorkspaceId;

use super::turmite::{Invoice, State, Turmite};
use super::{BillingError, BillingService, later};
use crate::entitlement::{Status, Tier};
use crate::services::notification::NotificationService;

/// The number of months that one order can buy.
pub const MONTHS: [i16; 4] = [1, 3, 6, 12];

/// The owner gets a reminder when this many days are left.
const REMINDER_DAYS: [i64; 2] = [7, 2];

/// The time that the paid orders give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prepaid {
    /// The plan now.
    pub plan: Tier,
    /// The start, from which the months of the email limit count.
    pub from: DateTime<Utc>,
    /// The end.
    pub until: DateTime<Utc>,
}

/// What the orders of a workspace give. They must be in the order of their start.
#[must_use]
pub fn running(orders: &[repo::PlanOrderRow]) -> Option<Prepaid> {
    let mut state: Option<Prepaid> = None;
    for order in orders {
        let (Some(at), None, Some(plan)) = (
            order.starts_at,
            order.refunded_at,
            Tier::for_sale(&order.plan_key),
        ) else {
            continue;
        };
        let months = u32::try_from(order.months).unwrap_or(0);
        let active = state.filter(|now| at < now.until);
        state = match active {
            Some(now) if order.kind == "upgrade" => Some(Prepaid {
                plan: if plan.rank > now.plan.rank {
                    plan
                } else {
                    now.plan
                },
                ..now
            }),
            // An upgrade whose time was refunded has nothing to move.
            None if order.kind == "upgrade" => state,
            Some(now) if plan == now.plan => Some(Prepaid {
                until: later(now.until, months),
                ..now
            }),
            // The plan changed between the order and its payment: the money buys days of the plan
            // that runs.
            Some(now) => Some(Prepaid {
                until: now.until
                    + Duration::days(
                        i64::from(order.amount_cents)
                            .saturating_mul(30)
                            .checked_div(i64::from(now.plan.monthly_cents))
                            .unwrap_or(0),
                    ),
                ..now
            }),
            None => Some(Prepaid {
                plan,
                from: at,
                until: later(at, months),
            }),
        };
    }
    state
}

/// The months that are left, the one that runs included.
fn months_left(prepaid: Prepaid, now: DateTime<Utc>) -> u32 {
    let mut months = 1;
    while months < 24 && later(now, months) < prepaid.until {
        months += 1;
    }
    months
}

impl Prepaid {
    /// The row that this time gives to its workspace.
    pub(super) fn subscription(self, workspace: WorkspaceId) -> repo::SubscriptionUpsert {
        repo::SubscriptionUpsert {
            workspace_id: workspace,
            provider: "prepaid",
            plan_key: self.plan.key.to_owned(),
            status: Status::Active.as_str().to_owned(),
            stripe_customer_id: None,
            stripe_subscription_id: None,
            currency: Some("usd".to_owned()),
            current_period_start: Some(self.from),
            current_period_end: Some(self.until),
            cancel_at_period_end: true,
            grace_until: None,
            next_plan_key: None,
        }
    }
}

impl BillingService {
    fn turmite(&self) -> Result<Turmite, BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let settings =
            self.ctx
                .config()
                .billing
                .turmite
                .as_ref()
                .ok_or(BillingError::Unconfigured {
                    setting: "TURMITE_URL",
                })?;
        Turmite::new(settings.url.clone(), settings.api_key.clone())
    }

    /// Open a payment page for months of a plan, and return its address.
    ///
    /// The same plan adds its months to the end of the time that runs. A larger plan keeps the end
    /// and costs the difference for each month that is left.
    pub async fn buy_months(
        &self,
        workspace: WorkspaceId,
        plan_key: &str,
        months: i16,
    ) -> Result<String, BillingError> {
        let server = self.turmite()?;
        let plan = Tier::for_sale(plan_key)
            .ok_or_else(|| BillingError::UnknownPlan(plan_key.to_owned()))?;
        if !MONTHS.contains(&months) {
            return Err(BillingError::NotPossible("Choose 1, 3, 6 or 12 months."));
        }
        self.require_payer(workspace).await?;
        self.sync(workspace).await?;

        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = repo::get_subscription(&mut conn, workspace).await?;
        if row
            .as_ref()
            .is_some_and(|row| row.provider == "stripe" && row.status != Status::Canceled.as_str())
        {
            return Err(BillingError::NotPossible(
                "A card pays for this workspace. Cancel that plan first. You can pay with crypto when it ends.",
            ));
        }
        let active = running(&repo::plan_orders(&mut conn, workspace).await?)
            .filter(|prepaid| now < prepaid.until);
        drop(conn);

        let (kind, months, cents, what) = match active {
            Some(prepaid) if plan.rank < prepaid.plan.rank => {
                return Err(BillingError::NotPossible(
                    "You can move to a smaller plan when the months that you paid for end.",
                ));
            }
            Some(prepaid) if plan.rank > prepaid.plan.rank => {
                let left = months_left(prepaid, now);
                let months = i16::try_from(left).unwrap_or(i16::MAX);
                let difference = plan
                    .monthly_cents
                    .saturating_sub(prepaid.plan.monthly_cents);
                (
                    "upgrade",
                    months,
                    difference.saturating_mul(i32::from(months)),
                    format!("Outhey, {} to {}", prepaid.plan.name, plan.name),
                )
            }
            _ => (
                "time",
                months,
                plan.monthly_cents.saturating_mul(i32::from(months)),
                format!(
                    "Outhey {}, {months} {}",
                    plan.name,
                    if months == 1 { "month" } else { "months" }
                ),
            ),
        };

        let order = repo::PlanOrderRow {
            id: uuid::Uuid::now_v7(),
            workspace_id: workspace,
            plan_key: plan.key.to_owned(),
            kind: kind.to_owned(),
            months,
            amount_cents: cents,
            invoice_url: None,
            payment_id: None,
            created_at: now,
            paid_at: None,
            starts_at: None,
            refunded_at: None,
        };
        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let order = order.clone();
            Box::pin(async move { repo::insert_plan_order(conn, &order).await })
        })
        .await?;

        let (page, base) = (self.billing_page(), self.ctx.config().public_url_base());
        let address = server
            .invoice(&Invoice {
                order: order.id,
                cents,
                what: &what,
                webhook: &format!("{base}/webhooks/turmite"),
                done: &format!("{page}?paid={}", order.id),
                back: &page,
            })
            .await?;
        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let (id, address) = (order.id, address.clone());
            Box::pin(async move { repo::set_plan_order_page(conn, workspace, id, &address).await })
        })
        .await?;
        Ok(address)
    }

    /// Read a payment from the server and give or take back what its order bought.
    ///
    /// Anyone can announce a payment. Only the answer of the server counts, so a repeat or an
    /// invented number changes nothing.
    pub async fn settle_payment(&self, id: u64) -> Result<(), BillingError> {
        let Some(payment) = self.turmite()?.payment(id).await? else {
            return Ok(());
        };
        let Some(number) = payment.order.filter(|_| payment.state != State::Open) else {
            return Ok(());
        };
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        let Some(order) = repo::find_plan_order(&mut conn, number).await? else {
            return Ok(());
        };
        drop(conn);

        let workspace = order.workspace_id;
        let scope = WorkspaceScope::system_for(workspace);
        let now = self.ctx.now();
        let payment_id = id.to_string();
        if payment.state == State::Refunded {
            scoped_transaction(self.ctx.pool(), &scope, |conn| {
                let payment_id = payment_id.clone();
                Box::pin(async move {
                    repo::refund_plan_order(conn, workspace, number, &payment_id, now).await
                })
            })
            .await?;
            return self.sync(workspace).await;
        }

        if payment.cents != Some(order.amount_cents) {
            tracing::error!(order = %number, payment = id, "a payment has another amount than its order");
            return Ok(());
        }
        let paid = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let payment_id = payment_id.clone();
            Box::pin(async move {
                repo::pay_plan_order(conn, workspace, number, &payment_id, now).await
            })
        })
        .await?;
        if !paid {
            tracing::error!(order = %number, payment = id, "a second payment paid the same order: send it back");
            return Ok(());
        }
        self.sync(workspace).await
    }

    /// The paid orders of a workspace, for the billing page.
    pub async fn orders(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Vec<repo::PlanOrderRow>, BillingError> {
        if !self.enabled() {
            return Ok(Vec::new());
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::plan_orders(&mut conn, workspace).await?)
    }

    /// Tell the owner that the prepaid time of a workspace ends soon. At most one mail for each
    /// entry of [`REMINDER_DAYS`].
    pub async fn remind_of_end(&self, workspace: WorkspaceId) -> Result<(), BillingError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let Some((plan_key, until)) = repo::get_subscription(&mut conn, workspace)
            .await?
            .filter(|row| row.provider == "prepaid")
            .and_then(|row| row.current_period_end.map(|until| (row.plan_key, until)))
            .filter(|(_, until)| now < *until)
        else {
            return Ok(());
        };
        let Some(due) = REMINDER_DAYS
            .iter()
            .map(|days| until - Duration::days(*days))
            .filter(|due| *due <= now)
            .max()
        else {
            return Ok(());
        };
        let Some((name, email)) = repo::owner_contact(&mut conn, workspace).await? else {
            return Ok(());
        };
        drop(conn);
        let claimed = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            Box::pin(async move { repo::claim_end_reminder(conn, workspace, due, now).await })
        })
        .await?;
        if !claimed {
            return Ok(());
        }

        let plan = Tier::for_sale(&plan_key).map_or("Outhey", |plan| plan.name);
        let day = until.format("%B %-d, %Y");
        let text = format!(
            "The {plan} plan of {name} ends on {day}. Add months to keep sending:\n\n{}\n\nAfter that day, campaigns stop. You can still read and export everything.",
            self.billing_page()
        );
        if let Err(error) = NotificationService::new(self.ctx.clone())
            .send_mail(
                &email,
                &email,
                &format!("Your Outhey plan ends on {day}"),
                &text,
            )
            .await
        {
            tracing::warn!(%error, workspace = %workspace.as_uuid(), "a reminder was not sent");
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "a unit test that cannot panic cannot fail"
)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().expect("an instant")
    }

    fn order(plan: Tier, kind: &str, months: i16, starts: &str) -> repo::PlanOrderRow {
        repo::PlanOrderRow {
            id: uuid::Uuid::now_v7(),
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::nil()),
            plan_key: plan.key.to_owned(),
            kind: kind.to_owned(),
            months,
            amount_cents: plan.monthly_cents * i32::from(months),
            invoice_url: None,
            payment_id: Some("1".to_owned()),
            created_at: at(starts),
            paid_at: Some(at(starts)),
            starts_at: Some(at(starts)),
            refunded_at: None,
        }
    }

    const JAN: &str = "2027-01-10T00:00:00Z";
    const FEB: &str = "2027-02-01T00:00:00Z";

    #[test]
    fn the_same_plan_adds_its_months_to_the_end() {
        let orders = [
            order(Tier::GROWTH, "time", 3, JAN),
            order(Tier::GROWTH, "time", 1, FEB),
        ];
        let state = running(&orders).expect("paid");
        assert_eq!(state.from, at(JAN));
        assert_eq!(state.until, at("2027-05-10T00:00:00Z"));
    }

    #[test]
    fn an_upgrade_keeps_the_end_and_a_refund_takes_it_back() {
        let mut orders = [
            order(Tier::STARTER, "time", 3, JAN),
            order(Tier::GROWTH, "upgrade", 3, FEB),
        ];
        let state = running(&orders).expect("paid");
        assert_eq!(state.plan, Tier::GROWTH);
        assert_eq!(state.until, at("2027-04-10T00:00:00Z"));

        orders[1].refunded_at = Some(at(FEB));
        assert_eq!(running(&orders).expect("paid").plan, Tier::STARTER);
        orders[1].refunded_at = None;
        orders[0].refunded_at = Some(at(FEB));
        assert_eq!(
            running(&orders),
            None,
            "an upgrade gives no time of its own"
        );
    }

    #[test]
    fn months_of_a_smaller_plan_do_not_become_months_of_a_larger_one() {
        let orders = [
            order(Tier::GROWTH, "time", 1, JAN),
            order(Tier::STARTER, "time", 12, FEB),
        ];
        let state = running(&orders).expect("paid");
        assert_eq!(state.plan, Tier::GROWTH);
        // 540 dollars buy 163 days of a plan that costs 99 dollars for 30.
        assert_eq!(
            state.until,
            at("2027-02-10T00:00:00Z") + Duration::days(163)
        );
    }

    #[test]
    fn time_that_ended_starts_again_from_the_payment() {
        let orders = [
            order(Tier::GROWTH, "time", 1, JAN),
            order(Tier::STARTER, "time", 1, "2027-06-01T00:00:00Z"),
        ];
        let state = running(&orders).expect("paid");
        assert_eq!(state.plan, Tier::STARTER);
        assert_eq!(state.from, at("2027-06-01T00:00:00Z"));
    }

    #[test]
    fn an_order_that_waits_gives_nothing_yet() {
        let mut waiting = order(Tier::GROWTH, "time", 1, JAN);
        waiting.starts_at = None;
        assert_eq!(running(&[waiting]), None);
    }

    #[test]
    fn the_running_month_counts_as_a_month_that_is_left() {
        let prepaid = Prepaid {
            plan: Tier::STARTER,
            from: at(JAN),
            until: at("2027-04-10T00:00:00Z"),
        };
        assert_eq!(months_left(prepaid, at("2027-01-10T00:00:01Z")), 3);
        assert_eq!(months_left(prepaid, at("2027-02-11T00:00:00Z")), 2);
        assert_eq!(months_left(prepaid, at("2027-04-09T00:00:00Z")), 1);
    }
}
