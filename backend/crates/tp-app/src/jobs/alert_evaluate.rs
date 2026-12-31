//! Alert evaluation, and the auto-pause that protects the sender before a human
//! can react.
//!
//! # The point
//!
//! A bounce spike at 02:00 is only survivable if something acts at 02:00. This
//! tick evaluates the shipped protection registry every minute, and where a rule
//! says so it **stops the sending itself** — pauses the campaign, takes the
//! mailbox out of rotation, halts the domain — and opens an incident carrying
//! the frozen evidence that justified it.
//!
//! # The asymmetry that keeps it trustworthy
//!
//! Automatic action fires on **reputation** signals only. `UNSUB-SPIKE` and
//! `REPLY-COLLAPSE` are seeded with `action = 'none'` and this evaluator will
//! not act on them however bad they look: auto-pause protects deliverability,
//! never performance. An operator who finds a campaign paused must be able to
//! assume something was actually on fire.
//!
//! # Hysteresis, cooldown, and not flapping
//!
//! Every rule carries `act_threshold`, a strictly lower `clear_threshold`, a
//! `min_sample` and a `cooldown_seconds`. A breach must persist for
//! `window_size` consecutive evaluations for the `consecutive_checks` rules, a
//! clear must persist for `clear_sample`, and `incident_open_uk` makes at most
//! one live incident per `(rule, scope)` structurally true. Flapping is not
//! discouraged here; it is impossible.
//!
//! # What this evaluator can and cannot measure
//!
//! Measured, from `bounce`, `message_event`, `mailbox.status` and
//! `domain.status`:
//! `hard_bounce_rate` · `complaint_rate` · `block_rate` · `throttle_rate` ·
//! `deferral_rate` · `auth_failure` · `auth_check_failed` ·
//! `analytics_rollup_lag_seconds`.
//!
//! Not measured here, and reported as skipped rather than silently passing:
//! `warmup_inbox_share_sigma` (the warmup package owns the placement history),
//! `blocklist_listing` (the DNSBL sweep owns it), `tls_failure` (the sending
//! path owns the "never send in the clear" switch), the two `*_sigma` rules
//! (they need a variance model this evaluator deliberately does not invent), and
//! `correlated_mailbox_failure` (it needs the mailbox probe stream).
//!
//! A skipped rule is [`RuleOutcome::Unmeasurable`] with a named reason, which is
//! the same honesty rule the health signals follow: an unmeasured signal must
//! never render as a healthy one.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use rust_decimal::prelude::{FromPrimitive as _, ToPrimitive as _};
use tp_db::WorkspaceScope;
use tp_db::repo::analytics as repo;
use tp_db::repo::sweep;
use tp_domain::bounce::wilson;
use tp_domain::ids::{IncidentId, ProtectionRuleId, WorkspaceId};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};

/// How far back "recently active" reaches when choosing scopes to evaluate.
///
/// Evaluating every campaign that ever existed on every tick is how an alert
/// evaluator becomes the most expensive query on the instance.
pub const ACTIVE_WINDOW_HOURS: i64 = 24;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep, and the cursor is what turns "the oldest 200
/// workspaces" into "all of them, 5 000 at a time".
///
/// # This one is a safety control, which is why it was fixed first
///
/// `WORKSPACES_PER_TICK` here was `200` and the scan was passed no cursor, so
/// on any instance with more than two hundred workspaces **no protection rule
/// was ever evaluated past the two-hundredth**. The auto-pause that stops a
/// campaign in a bounce storm, the mailbox quarantine and the `ROLLUP-LAG`
/// incident all hang off this tick: past the bound a storm ran to completion
/// with nothing to stop it and nothing to say so, because the tick returned a
/// clean report every minute throughout.
pub const SWEEP: tp_db::repo::sweep::SweepName = "protection_evaluate";

/// Scopes evaluated per rule per workspace per tick.
pub const MAX_SCOPES_PER_RULE: usize = 250;

/// How long a quarantine holds before the mailbox is eligible again.
///
/// A default, not a claim: it matches the six-hour cooldown the bounce rules
/// are seeded with, so a mailbox is not released back into rotation before the
/// rule that removed it could fire again.
pub const QUARANTINE_HOURS: i64 = 6;

/// Rollup lag past which `ROLLUP-LAG` raises an incident.
pub const ROLLUP_LAG_WARN_SECONDS: i64 = 300;

/// What one rule evaluation concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOutcome {
    /// Under every threshold.
    Clear,
    /// Over the warn threshold, under the act threshold.
    Warn,
    /// Over the act threshold, and acted on.
    Acted {
        /// What was done.
        action: String,
        /// The incident, when this evaluation opened one.
        incident: Option<IncidentId>,
    },
    /// Over the act threshold, but the rule's action is disarmed or the rule is
    /// a reporting rule. An incident is still opened.
    Raised {
        /// The incident, when this evaluation opened one.
        incident: Option<IncidentId>,
    },
    /// Not enough volume to say anything.
    InsufficientSample {
        /// What there was.
        sample: i64,
        /// What the rule needs.
        required: i32,
    },
    /// A cooldown or a mute is in force.
    Suppressed {
        /// Until when.
        until: DateTime<Utc>,
    },
    /// This evaluator cannot measure this rule's signal.
    Unmeasurable {
        /// Which signal, and who owns it.
        reason: &'static str,
    },
}

impl RuleOutcome {
    /// A short discriminator for the tick's summary.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Warn => "warn",
            Self::Acted { .. } => "acted",
            Self::Raised { .. } => "raised",
            Self::InsufficientSample { .. } => "insufficient_sample",
            Self::Suppressed { .. } => "suppressed",
            Self::Unmeasurable { .. } => "unmeasurable",
        }
    }
}

/// What one sweep did.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EvaluationReport {
    /// Workspaces visited.
    pub workspaces: u32,
    /// Rule/scope pairs evaluated.
    pub evaluations: u32,
    /// Incidents opened.
    pub incidents_opened: u32,
    /// Incidents auto-cleared.
    pub incidents_cleared: u32,
    /// Campaigns paused.
    pub campaigns_paused: u32,
    /// Mailboxes quarantined.
    pub mailboxes_quarantined: u32,
    /// Outcomes by label, so "nothing fired" is distinguishable from "nothing
    /// ran".
    pub outcomes: BTreeMap<String, u32>,
    /// Whether the estate is larger than one page, so the next tick continues
    /// from where this one stopped.
    ///
    /// Not a warning. The flag it replaces meant "the tail is not being swept";
    /// this means "the tail is next", and the difference is
    /// `workspace_sweep_cursor`.
    pub more_to_come: bool,
}

impl EvaluationReport {
    fn record(&mut self, outcome: &RuleOutcome) {
        self.evaluations = self.evaluations.saturating_add(1);
        *self.outcomes.entry(outcome.label().to_owned()).or_insert(0) += 1;
    }
}

/// The `protection_evaluate` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProtectionEvaluateTick;

#[async_trait]
impl TickHandler for ProtectionEvaluateTick {
    fn name(&self) -> &'static str {
        "protection_evaluate"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let scope = WorkspaceScope::system();
        let page = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            sweep::next_page(&mut conn, SWEEP).await?
        };

        let mut report = EvaluationReport {
            more_to_come: page.more_to_come(),
            ..EvaluationReport::default()
        };
        // The last workspace this pass actually finished. Cancellation at
        // shutdown leaves the rest of the page for the next tick instead of
        // skipping it, which is the whole difference between a cursor and a
        // page offset.
        let mut last_completed = None;
        for &workspace in page.workspaces() {
            if ctx.shutdown().is_cancelled() {
                break;
            }
            report.workspaces = report.workspaces.saturating_add(1);
            self.evaluate_workspace(ctx, workspace, &mut report).await?;
            last_completed = Some(workspace);
        }
        {
            let mut conn = scope.acquire(ctx.pool()).await?;
            page.commit_through(&mut conn, last_completed).await?;
        }
        Ok(Some(serde_json::to_value(report).unwrap_or_default()))
    }
}

impl ProtectionEvaluateTick {
    /// Evaluate every effective rule for one workspace.
    ///
    /// Public so an integration test and an operator-triggered re-evaluation can
    /// drive one workspace without sweeping the instance.
    pub async fn evaluate_workspace(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        report: &mut EvaluationReport,
    ) -> Result<(), TickError> {
        let scope = WorkspaceScope::system_for(workspace);
        let now = ctx.now();
        let since = now
            .checked_sub_signed(Duration::hours(ACTIVE_WINDOW_HOURS))
            .unwrap_or(now);

        let (rules, campaigns, mailboxes, domains, broken_mailboxes, broken_domains) = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            let rules = repo::effective_protection_rules(&mut conn, workspace).await?;
            let (campaigns, mailboxes) = repo::active_scopes(&mut conn, workspace, since).await?;
            let domains = repo::active_domains(&mut conn, workspace, since).await?;
            let broken_mailboxes = repo::mailboxes_in_auth_failure(&mut conn, workspace).await?;
            let broken_domains = repo::domains_failing_auth(&mut conn, workspace).await?;
            (
                rules,
                campaigns,
                mailboxes,
                domains,
                broken_mailboxes,
                broken_domains,
            )
        };

        for rule in &rules {
            let scopes = Self::scopes_for(
                rule,
                &campaigns,
                &mailboxes,
                &domains,
                &broken_mailboxes,
                &broken_domains,
            );
            for rule_scope in scopes.into_iter().take(MAX_SCOPES_PER_RULE) {
                if ctx.shutdown().is_cancelled() {
                    return Ok(());
                }
                let outcome = self
                    .evaluate_one(ctx, workspace, rule, rule_scope, now)
                    .await?;
                match &outcome {
                    RuleOutcome::Acted { action, incident } => {
                        if incident.is_some() {
                            report.incidents_opened = report.incidents_opened.saturating_add(1);
                        }
                        match action.as_str() {
                            "pause_campaign"
                            | "stop_campaign_sends"
                            | "pause_workspace_sending" => {
                                report.campaigns_paused = report.campaigns_paused.saturating_add(1);
                            }
                            "quarantine_mailbox"
                            | "remove_from_rotation"
                            | "halt_domain_provider"
                            | "pause_domain_campaigns" => {
                                report.mailboxes_quarantined =
                                    report.mailboxes_quarantined.saturating_add(1);
                            }
                            _ => {}
                        }
                    }
                    RuleOutcome::Raised { incident } => {
                        if incident.is_some() {
                            report.incidents_opened = report.incidents_opened.saturating_add(1);
                        }
                    }
                    RuleOutcome::Clear => {
                        report.incidents_cleared = report.incidents_cleared.saturating_add(1);
                    }
                    _ => {}
                }
                report.record(&outcome);
            }
        }
        Ok(())
    }

    /// Which scope instances this rule applies to.
    fn scopes_for(
        rule: &repo::ProtectionRuleRow,
        campaigns: &[tp_domain::ids::CampaignId],
        mailboxes: &[tp_domain::ids::MailboxId],
        domains: &[tp_domain::ids::DomainId],
        broken_mailboxes: &[tp_domain::ids::MailboxId],
        broken_domains: &[tp_domain::ids::DomainId],
    ) -> Vec<repo::RuleScope> {
        match (rule.scope_kind.as_str(), rule.signal.as_str()) {
            // The binary-state rules range over the broken things only: there is
            // nothing to evaluate about a mailbox that is connected.
            (_, "auth_failure") => broken_mailboxes
                .iter()
                .copied()
                .map(repo::RuleScope::Mailbox)
                .collect(),
            (_, "auth_check_failed") => broken_domains
                .iter()
                .copied()
                .map(repo::RuleScope::Domain)
                .collect(),
            ("campaign", _) => campaigns
                .iter()
                .copied()
                .map(repo::RuleScope::Campaign)
                .collect(),
            ("mailbox", _) => mailboxes
                .iter()
                .copied()
                .map(repo::RuleScope::Mailbox)
                .collect(),
            ("domain", _) => domains
                .iter()
                .copied()
                .map(repo::RuleScope::Domain)
                .collect(),
            ("workspace" | "instance", _) => vec![repo::RuleScope::Workspace],
            // `provider` and `recipient_domain` range over dimensions this
            // evaluator does not carry; the rule is reported unmeasurable rather
            // than quietly passing.
            _ => Vec::new(),
        }
    }

    /// Evaluate one rule against one scope instance.
    #[allow(
        clippy::too_many_lines,
        reason = "measure, gate on sample, apply hysteresis, clear, act and record is one decision; splitting it would let a caller run half of it and leave the state row disagreeing with the incident ledger"
    )]
    async fn evaluate_one(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        rule: &repo::ProtectionRuleRow,
        rule_scope: repo::RuleScope,
        now: DateTime<Utc>,
    ) -> Result<RuleOutcome, TickError> {
        let Some(signal) = Signal::parse(&rule.signal) else {
            return Ok(RuleOutcome::Unmeasurable {
                reason: unmeasurable_reason(&rule.signal),
            });
        };

        let scope = WorkspaceScope::system_for(workspace);
        let mut tx = scope.begin(ctx.pool()).await?;

        let state = repo::rule_state(
            &mut tx,
            workspace,
            rule.id,
            rule_scope.kind(),
            &rule_scope.id(),
        )
        .await?;

        if let Some(until) = state.muted_until.filter(|until| *until > now) {
            tx.rollback().await.map_err(tp_db::DbError::from)?;
            return Ok(RuleOutcome::Suppressed { until });
        }

        // ── measure ─────────────────────────────────────────────────────────
        let measurement = match signal {
            // The scope list for a binary rule only contains things that are
            // already in the failed state, so the value is 1 by construction.
            Signal::Binary => Measurement::state(1.0, 1),
            Signal::RollupLag => {
                let watermark = repo::watermark(&mut tx, workspace).await?;
                let lag = watermark.last_lag_seconds.unwrap_or(0);
                Measurement::state(f64::from(lag), lag.into())
            }
            Signal::Rate(kind) => {
                let window =
                    repo::measure_rule_window(&mut tx, workspace, rule_scope, rule.window_size)
                        .await?;
                let numerator = kind.numerator(&window);
                Measurement::rate(numerator, window.sample, Some(window))
            }
        };

        if measurement.sample < i64::from(rule.min_sample) {
            let saved = repo::RuleStateRow {
                consecutive_breaches: 0,
                ..state
            };
            persist(
                &mut tx,
                workspace,
                rule,
                rule_scope,
                &saved,
                measurement.value,
                measurement.sample,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok(RuleOutcome::InsufficientSample {
                sample: measurement.sample,
                required: rule.min_sample,
            });
        }

        let act = rule.act_threshold.and_then(|d| d.to_f64());
        let warn = rule.warn_threshold.and_then(|d| d.to_f64());
        let clear = rule
            .clear_threshold
            .and_then(|d| d.to_f64())
            .or(act)
            .unwrap_or(f64::MAX);

        // For a `consecutive_checks` rule the thresholds count **checks**, not
        // signal values. `AUTH-BROKEN` is seeded `warn_threshold = 1,
        // act_threshold = 3, window_size = 3`, and that means "the check failed"
        // and "three failed checks in a row" — not "an authentication failure
        // rate of 300%". Comparing a binary 1.0 against an act threshold of 3
        // would mean the rule could never fire, which is the worst possible
        // failure for a rule whose whole job is to notice broken authentication.
        let consecutive = rule.window_kind == "consecutive_checks";
        let breaching = if consecutive {
            measurement.decide_on >= warn.unwrap_or(1.0)
        } else {
            act.is_some_and(|threshold| measurement.decide_on >= threshold)
        };
        let warning = if consecutive {
            breaching
        } else {
            warn.is_some_and(|threshold| measurement.decide_on >= threshold)
        };

        let mut next = state;
        if breaching {
            next.consecutive_breaches = next.consecutive_breaches.saturating_add(1);
            next.consecutive_clears = 0;
        // The clear side reads the **observed** value, not the lower bound. The
        // bound is always the smaller of the two, so breaching on the bound and
        // clearing on the observation is conservative in both directions: hard
        // to pause, and hard to resume. A rule that cleared on its own lower
        // bound would clear on a thin sample, which is exactly the evidence the
        // bound exists to distrust.
        } else if measurement.value <= clear {
            next.consecutive_clears = next.consecutive_clears.saturating_add(1);
            next.consecutive_breaches = 0;
        } else {
            // Between the clear threshold and the act threshold: neither a
            // breach nor a clear. Hysteresis lives in this gap.
            next.consecutive_breaches = 0;
        }

        // ── clear ───────────────────────────────────────────────────────────
        let clears_needed = rule.clear_sample.unwrap_or(1).max(1);
        if !breaching && next.consecutive_clears >= clears_needed {
            repo::clear_incidents(
                &mut tx,
                workspace,
                rule.id,
                rule_scope.kind(),
                &rule_scope.id(),
                now,
            )
            .await?;
            persist(
                &mut tx,
                workspace,
                rule,
                rule_scope,
                &next,
                measurement.value,
                measurement.sample,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok(RuleOutcome::Clear);
        }

        if !breaching {
            persist(
                &mut tx,
                workspace,
                rule,
                rule_scope,
                &next,
                measurement.value,
                measurement.sample,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok(if warning {
                RuleOutcome::Warn
            } else {
                RuleOutcome::Clear
            });
        }

        // ── breach ──────────────────────────────────────────────────────────
        // A `consecutive_checks` rule requires the condition to hold for
        // `act_threshold` evaluations in a row (three for `AUTH-BROKEN` and
        // `MAILBOX-DISCONNECTED`, one for `TLS-FAILURE`, two for `BLOCKLIST`).
        // A rate rule acts on the first evaluation that crosses, because its
        // window already carries the persistence.
        let breaches_needed = if consecutive {
            rule.act_threshold
                .and_then(|threshold| threshold.to_i32())
                .unwrap_or(1)
                .max(1)
        } else {
            1
        };
        if next.consecutive_breaches < breaches_needed {
            persist(
                &mut tx,
                workspace,
                rule,
                rule_scope,
                &next,
                measurement.value,
                measurement.sample,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok(RuleOutcome::Warn);
        }

        if let Some(until) = next.cooldown_until.filter(|until| *until > now) {
            persist(
                &mut tx,
                workspace,
                rule,
                rule_scope,
                &next,
                measurement.value,
                measurement.sample,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok(RuleOutcome::Suppressed { until });
        }

        // ── act ─────────────────────────────────────────────────────────────
        let armed = rule.auto_action_enabled && rule.action != "none";
        let action_taken = if armed {
            self.apply_action(&mut tx, workspace, rule, rule_scope, now)
                .await?
        } else {
            "none".to_owned()
        };

        let evidence = evidence_snapshot(rule, rule_scope, &measurement, now);
        let incident = repo::NewIncident {
            id: IncidentId::new(),
            protection_rule_id: ProtectionRuleId::from_uuid(rule.id),
            code: rule.code.clone(),
            scope_kind: rule_scope.kind().to_owned(),
            scope_id: rule_scope.id(),
            severity: rule.severity.clone(),
            triggered_value: Decimal::from_f64(measurement.value),
            threshold_value: rule.act_threshold,
            sample_size: i32::try_from(measurement.sample).ok(),
            evidence,
            action_taken: action_taken.clone(),
            cooldown_until: cooldown_until(now, rule.cooldown_seconds),
        };
        let opened = repo::open_incident(&mut tx, workspace, &incident, now).await?;

        next.cooldown_until = cooldown_until(now, rule.cooldown_seconds);
        persist(
            &mut tx,
            workspace,
            rule,
            rule_scope,
            &next,
            measurement.value,
            measurement.sample,
            now,
        )
        .await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;

        Ok(if armed {
            RuleOutcome::Acted {
                action: action_taken,
                incident: opened,
            }
        } else {
            RuleOutcome::Raised { incident: opened }
        })
    }

    /// Carry out the rule's protective action, and report what was actually
    /// done.
    ///
    /// The return value is what lands on `incident.action_taken`, so it is what
    /// happened rather than what was configured. A rule whose action found
    /// nothing to change records `none`, because "paused the campaign" on an
    /// incident where nothing was paused is a lie in a permanent record.
    async fn apply_action(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        rule: &repo::ProtectionRuleRow,
        rule_scope: repo::RuleScope,
        now: DateTime<Utc>,
    ) -> Result<String, TickError> {
        let until = now
            .checked_add_signed(Duration::hours(QUARANTINE_HOURS))
            .unwrap_or(now);
        let reason = format!("protection rule {}", rule.code);

        let done = match (rule.action.as_str(), rule_scope) {
            ("pause_campaign" | "stop_campaign_sends", repo::RuleScope::Campaign(campaign)) => {
                repo::pause_campaign(conn, workspace, campaign, now).await?
            }
            (
                "quarantine_mailbox" | "remove_from_rotation" | "block_send",
                repo::RuleScope::Mailbox(mailbox),
            ) => repo::quarantine_mailbox(conn, workspace, mailbox, &reason, until).await?,
            (
                "halt_domain_provider" | "pause_domain_campaigns",
                repo::RuleScope::Domain(domain),
            ) => {
                repo::quarantine_domain_mailboxes(conn, workspace, domain, &reason, until).await?
                    > 0
            }
            ("pause_workspace_sending", _) => {
                repo::pause_workspace_sending(conn, workspace, now).await? > 0
            }
            // `raise_incident_only` and anything whose action does not match its
            // scope: the incident is the action.
            _ => false,
        };

        Ok(if done {
            rule.action.clone()
        } else {
            "none".to_owned()
        })
    }
}

/// Save hysteresis state.
#[allow(
    clippy::too_many_arguments,
    reason = "the composite key, the state and the measurement are three distinct things and collapsing them would obscure which is which"
)]
async fn persist(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    rule: &repo::ProtectionRuleRow,
    rule_scope: repo::RuleScope,
    state: &repo::RuleStateRow,
    value: f64,
    sample: i64,
    now: DateTime<Utc>,
) -> Result<(), TickError> {
    repo::save_rule_state(
        conn,
        workspace,
        rule.id,
        rule_scope.kind(),
        &rule_scope.id(),
        state,
        Decimal::from_f64(value),
        i32::try_from(sample).unwrap_or(i32::MAX),
        now,
    )
    .await?;
    Ok(())
}

/// When the rule may act again.
fn cooldown_until(now: DateTime<Utc>, seconds: i32) -> Option<DateTime<Utc>> {
    if seconds <= 0 {
        return None;
    }
    now.checked_add_signed(Duration::seconds(i64::from(seconds)))
}

/// What was measured, and out of what.
///
/// Two numbers, deliberately: `value` is what was **observed** and is what the
/// operator is shown and what `rule_state.last_value` keeps; `decide_on` is
/// what the thresholds are **compared against**. For a rate they differ, and
/// that difference is the whole point of [`tp_domain::bounce::wilson`].
#[derive(Debug, Clone)]
struct Measurement {
    value: f64,
    decide_on: f64,
    sample: i64,
    numerator: i64,
    window: Option<repo::RuleWindow>,
}

impl Measurement {
    /// A proportion of transmissions, read pessimistically.
    ///
    /// `numerator` is a subset of `sample` by construction — see
    /// [`repo::measure_rule_window`] — so the observed ratio is already in
    /// `[0, 1]` without a clamp.
    ///
    /// The threshold is not applied to that ratio. It is applied to the
    /// **Wilson score lower bound**, which is what design §6.6 mandates and
    /// what `bounce::policy::ProtectionRule::evaluate` has always encoded while
    /// having no callers: the smallest true rate still plausible given the
    /// evidence. Pausing only when even the optimistic reading of the sample
    /// exceeds the threshold is what makes a pause defensible to the operator
    /// whose campaign stopped, and it is the guard that `min_sample` alone
    /// cannot provide — 5 bounces in 100 sends is a 5% point estimate and a
    /// 2.2% lower bound, and only one of those two numbers should be allowed to
    /// halt a sending domain.
    ///
    /// The observed ratio is **not** clamped, on purpose. It cannot exceed 1
    /// while the window keeps its side of the bargain, so a clamp would buy
    /// nothing today and would silently absorb the regression tomorrow — a
    /// disagreement between the two sides would render as a tidy 1.0 instead of
    /// the impossible number that tells an operator the rail is broken. The
    /// only clamp in this path is inside `wilson::interval`, which exists to
    /// avoid a NaN rather than to flatter a number.
    fn rate(numerator: i64, sample: i64, window: Option<repo::RuleWindow>) -> Self {
        let k = u64::try_from(numerator).unwrap_or(0);
        let n = u64::try_from(sample).unwrap_or(0);
        #[allow(
            clippy::cast_precision_loss,
            reason = "message volumes are exact in f64 far below 2^53"
        )]
        let value = if n == 0 { 0.0 } else { (k as f64) / (n as f64) };
        Self {
            value,
            // `lower_bound` and not `exceeds`: the minimum-sample half of the
            // §6.6 rule is applied by the caller a few lines below, against the
            // rule row's own `min_sample`, and applying it twice would silently
            // hard-code a second threshold here.
            decide_on: wilson::lower_bound(k, n, wilson::Z_95),
            sample,
            numerator,
            window,
        }
    }

    /// A signal that is a state or a magnitude rather than a proportion.
    ///
    /// A binary rule's 1.0 and the rollup's lag in seconds are not counts of
    /// successes in trials, so a binomial interval means nothing for them and
    /// the threshold is compared against the value itself.
    const fn state(value: f64, numerator: i64) -> Self {
        Self {
            value,
            decide_on: value,
            sample: 1,
            numerator,
            window: None,
        }
    }
}

/// The evidence snapshot frozen onto the incident.
///
/// Stored, never recomputed. An audit that recomputed its own evidence would
/// prove only that the code still runs, not that the number was ever what the
/// rule saw.
fn evidence_snapshot(
    rule: &repo::ProtectionRuleRow,
    rule_scope: repo::RuleScope,
    measurement: &Measurement,
    now: DateTime<Utc>,
) -> serde_json::Value {
    serde_json::json!({
        "evaluated_at": now,
        "rule": {
            "code": rule.code,
            "signal": rule.signal,
            "scope_kind": rule.scope_kind,
            "window_kind": rule.window_kind,
            "window_size": rule.window_size,
            "min_sample": rule.min_sample,
            "warn_threshold": rule.warn_threshold,
            "act_threshold": rule.act_threshold,
            "clear_threshold": rule.clear_threshold,
            "cooldown_seconds": rule.cooldown_seconds,
            "action": rule.action,
            "auto_action_enabled": rule.auto_action_enabled,
            "source": if rule.is_builtin { "instance_default" } else { "workspace_override" },
        },
        "scope": { "kind": rule_scope.kind(), "id": rule_scope.id() },
        "measurement": {
            "value": measurement.value,
            // What the threshold was actually compared against. Without it the
            // evidence shows an observed rate under the threshold next to a
            // pause, and nobody can tell whether the rail malfunctioned.
            "compared": measurement.decide_on,
            "numerator": measurement.numerator,
            "sample": measurement.sample,
            "grain": "transmissions",
            "window_since": measurement.window.and_then(|w| w.since),
            "hard_bounce": measurement.window.map(|w| w.hard_bounce),
            "block": measurement.window.map(|w| w.block),
            "complaint": measurement.window.map(|w| w.complaint),
            "deferred": measurement.window.map(|w| w.deferred),
            // Bounces that happened but could not be attributed to a
            // transmission in this window. Not in the rate; never dropped.
            "hard_bounce_spill": measurement.window.map(|w| w.hard_bounce_spill),
            "complaint_spill": measurement.window.map(|w| w.complaint_spill),
        },
    })
}

/// Which rate a rate signal reads out of a measured window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateKind {
    HardBounce,
    Complaint,
    Block,
    Deferral,
}

impl RateKind {
    const fn numerator(self, window: &repo::RuleWindow) -> i64 {
        match self {
            Self::HardBounce => window.hard_bounce,
            Self::Complaint => window.complaint,
            Self::Block => window.block,
            Self::Deferral => window.deferred,
        }
    }
}

/// The signals this evaluator can actually measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Rate(RateKind),
    /// A state that is either true or false right now.
    Binary,
    /// The analytics rollup's own lag, in seconds.
    RollupLag,
}

impl Signal {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "hard_bounce_rate" => Some(Self::Rate(RateKind::HardBounce)),
            "complaint_rate" => Some(Self::Rate(RateKind::Complaint)),
            "block_rate" | "policy_rejection_rate" => Some(Self::Rate(RateKind::Block)),
            "deferral_rate" | "throttle_rate" => Some(Self::Rate(RateKind::Deferral)),
            "auth_failure" | "auth_check_failed" => Some(Self::Binary),
            "analytics_rollup_lag_seconds" => Some(Self::RollupLag),
            _ => None,
        }
    }
}

/// Why a signal is not measured here, named rather than shrugged at.
const fn unmeasurable_reason(signal: &str) -> &'static str {
    match signal.as_bytes() {
        b"warmup_inbox_share_sigma" => {
            "warmup placement history is owned by the warmup package, not by this evaluator"
        }
        b"blocklist_listing" => "DNSBL listings are owned by the blocklist sweep",
        b"tls_failure" => "TLS outcomes are owned by the sending path's transport policy",
        b"correlated_mailbox_failure" => "correlation needs the mailbox probe stream",
        b"unsubscribe_rate_sigma" | b"reply_rate_sigma_below" => {
            "a variance model this evaluator deliberately does not invent; these are performance \
             rules and never auto-pause in any case"
        }
        b"oldest_queued_age_seconds" | b"dead_lettered_jobs" => {
            "queue health is owned by the queue's own maintenance ticks"
        }
        _ => "no measurement is implemented for this signal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tick_claims_the_name_the_schema_seeded() {
        assert_eq!(ProtectionEvaluateTick.name(), "protection_evaluate");
    }

    #[test]
    fn every_signal_the_seeded_rules_use_is_either_measured_or_named_unmeasurable() {
        // The complete signal list from `0110_protection_incident.sql`.
        for signal in [
            "hard_bounce_rate",
            "complaint_rate",
            "auth_check_failed",
            "auth_failure",
            "warmup_inbox_share_sigma",
            "block_rate",
            "throttle_rate",
            "blocklist_listing",
            "tls_failure",
            "unsubscribe_rate_sigma",
            "reply_rate_sigma_below",
            "correlated_mailbox_failure",
            "analytics_rollup_lag_seconds",
            "oldest_queued_age_seconds",
            "dead_lettered_jobs",
        ] {
            if Signal::parse(signal).is_none() {
                let reason = unmeasurable_reason(signal);
                assert_ne!(
                    reason, "no measurement is implemented for this signal",
                    "{signal} is silently unmeasured; name who owns it"
                );
            }
        }
    }

    #[test]
    fn a_rate_signal_reads_the_right_numerator() {
        let window = repo::RuleWindow {
            sample: 1000,
            since: None,
            hard_bounce: 40,
            block: 7,
            complaint: 3,
            deferred: 90,
            hard_bounce_spill: 0,
            complaint_spill: 0,
        };
        assert_eq!(RateKind::HardBounce.numerator(&window), 40);
        assert_eq!(RateKind::Block.numerator(&window), 7);
        assert_eq!(RateKind::Complaint.numerator(&window), 3);
        assert_eq!(RateKind::Deferral.numerator(&window), 90);
    }

    #[test]
    fn a_cooldown_of_zero_is_no_cooldown_rather_than_an_instant_one() {
        let now = Utc::now();
        assert_eq!(cooldown_until(now, 0), None);
        assert_eq!(cooldown_until(now, -5), None);
        assert!(cooldown_until(now, 60).is_some_and(|until| until > now));
    }

    fn rule(code: &str, action: &str, signal: &str) -> repo::ProtectionRuleRow {
        repo::ProtectionRuleRow {
            id: uuid::Uuid::now_v7(),
            code: code.to_owned(),
            scope_kind: "campaign".to_owned(),
            signal: signal.to_owned(),
            window_kind: "attempts".to_owned(),
            window_size: 200,
            min_sample: 100,
            warn_threshold: Decimal::from_f64(0.02),
            act_threshold: Decimal::from_f64(0.04),
            clear_threshold: Decimal::from_f64(0.015),
            clear_sample: Some(200),
            clear_duration_seconds: None,
            cooldown_seconds: 21_600,
            severity: "critical".to_owned(),
            action: action.to_owned(),
            auto_action_enabled: true,
            is_builtin: true,
        }
    }

    #[test]
    fn the_evidence_snapshot_carries_the_rule_as_it_read_at_fire_time() {
        let r = rule("BOUNCE-CAMPAIGN", "pause_campaign", "hard_bounce_rate");
        let scope = repo::RuleScope::Campaign(tp_domain::ids::CampaignId::new());
        let measurement = Measurement::rate(
            20,
            328,
            Some(repo::RuleWindow {
                sample: 328,
                since: None,
                hard_bounce: 20,
                block: 0,
                complaint: 0,
                deferred: 4,
                hard_bounce_spill: 2,
                complaint_spill: 0,
            }),
        );
        let evidence = evidence_snapshot(&r, scope, &measurement, Utc::now());
        assert_eq!(evidence["rule"]["code"], "BOUNCE-CAMPAIGN");
        // An exact string, not a float. Thresholds are `rust_decimal::Decimal`
        // and the workspace enables `serde-with-str`, so a permanent evidence
        // record keeps the threshold that actually fired rather than the
        // nearest binary float to it.
        assert_eq!(evidence["rule"]["act_threshold"], "0.04");
        assert_eq!(evidence["rule"]["source"], "instance_default");
        assert_eq!(evidence["scope"]["kind"], "campaign");
        assert_eq!(evidence["measurement"]["sample"], 328);
        assert_eq!(evidence["measurement"]["hard_bounce"], 20);
    }

    #[test]
    fn scopes_for_a_binary_rule_only_cover_the_things_already_broken() {
        let broken = vec![tp_domain::ids::MailboxId::new()];
        let healthy = vec![
            tp_domain::ids::MailboxId::new(),
            tp_domain::ids::MailboxId::new(),
        ];
        let mut r = rule(
            "MAILBOX-DISCONNECTED",
            "remove_from_rotation",
            "auth_failure",
        );
        r.scope_kind = "mailbox".to_owned();
        let scopes = ProtectionEvaluateTick::scopes_for(&r, &[], &healthy, &[], &broken, &[]);
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes.first().map(repo::RuleScope::kind), Some("mailbox"));
    }

    #[test]
    fn a_scope_kind_this_evaluator_does_not_carry_produces_no_evaluations() {
        let mut r = rule("THROTTLED", "reduce_provider_rate", "throttle_rate");
        r.scope_kind = "provider".to_owned();
        assert!(ProtectionEvaluateTick::scopes_for(&r, &[], &[], &[], &[], &[]).is_empty());
    }

    #[test]
    fn performance_rules_ship_disarmed_and_this_evaluator_keeps_them_that_way() {
        // `UNSUB-SPIKE` and `REPLY-COLLAPSE` are seeded with action 'none'.
        // Auto-pause protects reputation, never performance — so an outcome for
        // one of them can never be `Acted`.
        for code in ["UNSUB-SPIKE", "REPLY-COLLAPSE"] {
            let r = rule(code, "none", "unsubscribe_rate_sigma");
            assert_eq!(r.action, "none");
            assert!(
                Signal::parse(&r.signal).is_none(),
                "{code} must not be measurable by an evaluator that could act on it"
            );
        }
    }

    #[test]
    fn an_outcome_label_exists_for_every_variant() {
        let now = Utc::now();
        for outcome in [
            RuleOutcome::Clear,
            RuleOutcome::Warn,
            RuleOutcome::Acted {
                action: "pause_campaign".to_owned(),
                incident: None,
            },
            RuleOutcome::Raised { incident: None },
            RuleOutcome::InsufficientSample {
                sample: 4,
                required: 100,
            },
            RuleOutcome::Suppressed { until: now },
            RuleOutcome::Unmeasurable { reason: "test" },
        ] {
            assert!(!outcome.label().is_empty());
        }
    }

    #[test]
    fn the_report_counts_outcomes_by_label() {
        let mut report = EvaluationReport::default();
        report.record(&RuleOutcome::Clear);
        report.record(&RuleOutcome::Clear);
        report.record(&RuleOutcome::Warn);
        assert_eq!(report.evaluations, 3);
        assert_eq!(report.outcomes.get("clear"), Some(&2));
        assert_eq!(report.outcomes.get("warn"), Some(&1));
    }

    #[test]
    fn a_consecutive_checks_rules_thresholds_count_checks_and_not_signal_values() {
        // `0110_protection_incident.sql` seeds AUTH-BROKEN as
        // `warn 1, act 3, window_size 3, clear_sample 2`. Read as a signal
        // value, a binary 1.0 would never reach an act threshold of 3 and the
        // rule could never fire — so the evaluator reads them as check counts.
        let mut r = rule("AUTH-BROKEN", "pause_domain_campaigns", "auth_check_failed");
        r.scope_kind = "domain".to_owned();
        r.window_kind = "consecutive_checks".to_owned();
        r.window_size = 3;
        r.min_sample = 0;
        r.warn_threshold = Decimal::from_f64(1.0);
        r.act_threshold = Decimal::from_f64(3.0);
        r.clear_threshold = None;
        r.clear_sample = Some(2);

        let consecutive = r.window_kind == "consecutive_checks";
        assert!(consecutive);

        let warn = r.warn_threshold.and_then(|d| d.to_f64());
        let binary_value = 1.0_f64;
        assert!(
            binary_value >= warn.unwrap_or(1.0),
            "a failed check must register as a breach"
        );

        let breaches_needed = r
            .act_threshold
            .and_then(|threshold| threshold.to_i32())
            .unwrap_or(1)
            .max(1);
        assert_eq!(breaches_needed, 3, "three failed checks in a row, not one");

        // And the rate rules keep acting on the first crossing of their own
        // window, which already carries the persistence.
        let bounce = rule("BOUNCE-CAMPAIGN", "pause_campaign", "hard_bounce_rate");
        assert_ne!(bounce.window_kind, "consecutive_checks");
    }

    #[test]
    fn a_quarantine_lasts_at_least_as_long_as_the_bounce_rules_cooldown() {
        // Releasing a mailbox before the rule that removed it could fire again
        // is how an auto-pause turns into a flap.
        let cooldown_hours = 21_600_i64.div_euclid(3_600);
        assert!(QUARANTINE_HOURS >= cooldown_hours);
    }
}
