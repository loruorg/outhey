//! The third source of price truth: **what Stripe will actually charge.**
//!
//! # Why this module exists
//!
//! There are three places a price is written down, and only one of them moves
//! money:
//!
//! | Source | What it is | Consequence of being wrong |
//! |---|---|---|
//! | [`crate::entitlement::Tier`] | what the server believes a tier costs | seeds `plan_price`, prints in the API |
//! | `web/src/pages/pricing.astro` | what the visitor was shown | in the EU the displayed price **is the offer** |
//! | A Stripe Price object | what the card is debited | a chargeback |
//!
//! A customer shown $79, recorded as Growth, and debited $99 by a stale Stripe
//! Price is not a display bug. It is a disputed charge, and under the EU
//! Consumer Rights Directive the price displayed at the point of offer is the
//! one that binds. Nothing in this repository compared the third column to the
//! first until this module existed.
//!
//! # The comparison is pure, because it has to be testable without Stripe
//!
//! Everything here is a function over values: [`expected_prices`] derives what
//! the catalogue asks for, [`parse_price`] turns one Stripe JSON object into
//! [`StripePrice`], and [`compare`] returns **every** way the two disagree.
//! There is no I/O in this file. The one network call in the whole check —
//! `GET /v1/prices` — lives in [`crate::services::billing`] behind the `billing`
//! feature, and it does nothing but produce the [`StripePrice`] this file then
//! judges.
//!
//! That split is deliberate and it is the only reason this check can be trusted
//! at all: there is no Stripe account, no live key and no network in CI, so the
//! *fetch* is unexercised there and the *judgement* is exercised exhaustively.
//!
//! # The trap this module is mostly written around
//!
//! The catalogue stores two annual numbers and they are not interchangeable.
//! [`Tier::annual_monthly_cents`] is a **display** figure — "$63/mo billed
//! annually" — and [`Tier::annual_total_cents`] is what is actually charged,
//! once a year. A Stripe annual Price must therefore be
//! `unit_amount = annual_monthly_cents × 12` with `recurring.interval = "year"`.
//! A check that compared `annual_monthly_cents` against a `year`-interval price
//! would report every correct annual price as a twelvefold overcharge, and a
//! check that expected `interval = "month"` would pass a price that bills twelve
//! times a year at the annual rate. Both mistakes are one character apart from
//! the right answer, so both are pinned by tests below.
//!
//! # What is *not* audited, said out loud
//!
//! * **Enterprise.** research-pricing.md §4.1 creates Enterprise prices per
//!   deal, as `enterprise_<account>_<term>`, and
//!   [`crate::services::billing::BillingService::create_checkout_session`]
//!   refuses the tier outright. The catalogue's `enterprise_monthly_usd` is a
//!   seeding artefact that will never exist in Stripe, so it is reported as
//!   *not audited* with that reason attached — never as a missing price, and
//!   never as passing.
//! * **Metered prices.** Email overage, credit draw-down and the contact blocks
//!   of §4.1 are tiered and quantity-managed; they carry no single
//!   `unit_amount` to compare. Only the flat per-tier subscription prices are
//!   judged here.
//! * **Currencies other than `usd`.** The catalogue only ever seeds `usd`
//!   ([`CATALOGUE_CURRENCY`]). When a Stripe Price carries `currency_options`
//!   the audit reads the USD entry out of them, so a multi-currency price is
//!   compared correctly rather than reported as a currency mismatch.

use std::fmt;

use serde_json::Value;

use crate::entitlement::Tier;

/// The one currency the shipped catalogue prices in.
///
/// research-pricing.md §4.1 sells EUR and GBP through `currency_options` on the
/// same Price rather than through parallel Price objects, so there is still one
/// `lookup_key` per (tier, term) and this stays a single value.
pub const CATALOGUE_CURRENCY: &str = "usd";

/// The `recurring.interval_count` a subscription price must carry.
///
/// Named because `interval_count = 3` on a `month` price is a quarterly charge
/// that looks exactly like a monthly one in every other field.
pub const REQUIRED_INTERVAL_COUNT: i64 = 1;

/// The `recurring.usage_type` a flat plan price must carry.
///
/// `metered` here would mean the tier subscription was pointed at the email
/// volume price, which bills nothing up front and everything per event.
pub const REQUIRED_USAGE_TYPE: &str = "licensed";

// ═══════════════════════════════════════════════════════════════════════════
// Term
// ═══════════════════════════════════════════════════════════════════════════

/// Monthly or annual, and the Stripe interval each one implies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Term {
    /// Charged every month.
    Monthly,
    /// Charged once a year, for twelve months.
    Annual,
}

impl Term {
    /// Both terms, in catalogue order.
    pub const ALL: [Self; 2] = [Self::Monthly, Self::Annual];

    /// The `plan_price.term` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Annual => "annual",
        }
    }

    /// Parse a `plan_price.term`. `None` for anything else, which the caller
    /// must report as un-auditable rather than guess at.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "monthly" => Some(Self::Monthly),
            "annual" => Some(Self::Annual),
            _ => None,
        }
    }

    /// The `recurring.interval` Stripe must report for this term.
    ///
    /// **`Annual` is `year`, not twelve months.** The catalogue charges the
    /// whole year at once; a `month` interval at the annual amount would bill
    /// the year's price twelve times.
    #[must_use]
    pub const fn stripe_interval(self) -> &'static str {
        match self {
            Self::Monthly => "month",
            Self::Annual => "year",
        }
    }
}

impl fmt::Display for Term {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// What the catalogue asks for
// ═══════════════════════════════════════════════════════════════════════════

/// One price the shipped catalogue expects to exist, in Stripe and in
/// `plan_price`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedPrice {
    /// `plan.key`.
    pub plan_key: String,
    /// Monthly or annual.
    pub term: Term,
    /// ISO 4217, lowercase.
    pub currency: String,
    /// **What the card is debited on one charge**, in the currency's minor
    /// unit. For [`Term::Annual`] this is the whole year, not the monthly
    /// equivalent the pricing page displays.
    pub unit_amount_cents: i32,
    /// The Stripe `lookup_key`. The application resolves prices by this and
    /// never by `price_…`, so a price can be replaced without a deploy
    /// (research-pricing.md §4.1).
    pub lookup_key: String,
    /// Whether Checkout will ever sell this. `false` for Enterprise, which is
    /// quote-driven and priced per deal.
    pub sold_through_checkout: bool,
}

/// The prices one tier expects, in catalogue order.
///
/// **The single derivation.** `plan_price` is seeded from this and the Stripe
/// audit compares against this, so the seeded row and the audited expectation
/// cannot drift apart — there is only one place the arithmetic happens.
///
/// Empty for a tier with no price: Free and the self-hosted pseudo-tier sell
/// nothing, so there is nothing for Stripe to hold.
#[must_use]
pub fn expected_prices(tier: Tier) -> Vec<ExpectedPrice> {
    if tier.monthly_cents == 0 {
        return Vec::new();
    }
    // Enterprise has a catalogue number so the API can quote one, but §4.1
    // creates its Prices per deal and Checkout refuses the tier, so no
    // `enterprise_monthly_usd` will ever exist in Stripe.
    let sold = tier.key != Tier::ENTERPRISE.key;
    Term::ALL
        .into_iter()
        .map(|term| ExpectedPrice {
            plan_key: tier.key.to_owned(),
            term,
            currency: CATALOGUE_CURRENCY.to_owned(),
            unit_amount_cents: match term {
                Term::Monthly => tier.monthly_cents,
                // The year, charged once. Not `annual_monthly_cents`, which is
                // the figure the pricing page displays.
                Term::Annual => tier.annual_total_cents(),
            },
            lookup_key: format!("{}_{}_{CATALOGUE_CURRENCY}", tier.key, term.as_str()),
            sold_through_checkout: sold,
        })
        .collect()
}

/// Every price the shipped cloud catalogue expects, across every tier.
#[must_use]
pub fn catalogue_expectations() -> Vec<ExpectedPrice> {
    Tier::CLOUD
        .iter()
        .copied()
        .flat_map(expected_prices)
        .collect()
}

// ═══════════════════════════════════════════════════════════════════════════
// What Stripe says
// ═══════════════════════════════════════════════════════════════════════════

/// One Stripe Price object, reduced to the fields that decide what is charged.
///
/// Every field that Stripe may omit is an `Option`, and a `None` never becomes
/// a fault on its own: "Stripe did not tell us" and "Stripe told us something
/// wrong" are different answers and only the second is a defect.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StripePrice {
    /// `price_…`.
    pub id: String,
    /// The `lookup_key` Stripe holds, when it holds one.
    pub lookup_key: Option<String>,
    /// Whether the price may still be bought. `None` when the field was absent.
    pub active: Option<bool>,
    /// The Price's base currency, lowercase.
    pub currency: String,
    /// The base-currency amount in minor units. `None` for a tiered price,
    /// which carries its amounts in `tiers` instead.
    pub unit_amount: Option<i64>,
    /// `per_unit` or `tiered`.
    pub billing_scheme: Option<String>,
    /// `currency_options`, flattened to `(currency, unit_amount)`.
    pub currency_options: Vec<(String, i64)>,
    /// `recurring.interval`. `None` for a one-time price.
    pub recurring_interval: Option<String>,
    /// `recurring.interval_count`.
    pub recurring_interval_count: Option<i64>,
    /// `recurring.usage_type`.
    pub usage_type: Option<String>,
}

/// Why a Stripe payload could not be read as a Price.
///
/// A parse failure is never treated as "the price is fine": the caller reports
/// it as *not observed*, with this text attached.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PriceParseError {
    /// The value was not a JSON object at all.
    #[error("the payload is not a JSON object")]
    NotAnObject,
    /// `object` was present and was not `price`.
    #[error("the payload is a Stripe `{0}`, not a `price`")]
    NotAPrice(String),
    /// No `id`, so nothing could be named in a report.
    #[error("the price carries no `id`")]
    NoId,
    /// No `currency`, so no amount could be attributed to one.
    #[error("price {0} carries no `currency`")]
    NoCurrency(String),
    /// A list endpoint answered with something that was not a list.
    #[error("the payload is not a Stripe list")]
    NotAList,
}

/// Read one Stripe Price object.
///
/// Strict about the two fields a comparison cannot proceed without — `id` and
/// `currency` — and tolerant about everything else, because Stripe adds fields
/// and a reader that refused an unfamiliar payload would fail the audit on a
/// Stripe release rather than on a mispriced tier.
pub fn parse_price(value: &Value) -> Result<StripePrice, PriceParseError> {
    let object = value.as_object().ok_or(PriceParseError::NotAnObject)?;

    if let Some(kind) = object.get("object").and_then(Value::as_str)
        && kind != "price"
    {
        return Err(PriceParseError::NotAPrice(kind.to_owned()));
    }

    let id = object
        .get("id")
        .and_then(Value::as_str)
        .ok_or(PriceParseError::NoId)?
        .to_owned();
    let currency = object
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| PriceParseError::NoCurrency(id.clone()))?
        .to_ascii_lowercase();

    let recurring = object.get("recurring").and_then(Value::as_object);

    Ok(StripePrice {
        id,
        lookup_key: object
            .get("lookup_key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        active: object.get("active").and_then(Value::as_bool),
        currency,
        unit_amount: object.get("unit_amount").and_then(Value::as_i64),
        billing_scheme: object
            .get("billing_scheme")
            .and_then(Value::as_str)
            .map(str::to_owned),
        currency_options: object
            .get("currency_options")
            .and_then(Value::as_object)
            .map(|options| {
                options
                    .iter()
                    .filter_map(|(code, entry)| {
                        let amount = entry.get("unit_amount").and_then(Value::as_i64)?;
                        Some((code.to_ascii_lowercase(), amount))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        recurring_interval: recurring
            .and_then(|map| map.get("interval"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        recurring_interval_count: recurring
            .and_then(|map| map.get("interval_count"))
            .and_then(Value::as_i64),
        usage_type: recurring
            .and_then(|map| map.get("usage_type"))
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// Read a `GET /v1/prices?lookup_keys[]=…` answer.
///
/// A malformed entry inside an otherwise valid list is **not** skipped: it
/// returns `Err`, because dropping it would turn "one of the two prices under
/// this lookup key is unreadable" into "there is one price and it is fine".
pub fn parse_price_list(value: &Value) -> Result<Vec<StripePrice>, PriceParseError> {
    let data = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or(PriceParseError::NotAList)?;
    data.iter().map(parse_price).collect()
}

// ═══════════════════════════════════════════════════════════════════════════
// The comparison
// ═══════════════════════════════════════════════════════════════════════════

/// One way a Stripe Price disagrees with the catalogue.
///
/// Exhaustive rather than `#[non_exhaustive]`: every consumer must decide what
/// to say about a new kind of disagreement, and a wildcard arm is how a new
/// money fault gets reported as nothing at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriceFault {
    /// Stripe holds the price but it is archived. Checkout will refuse it.
    Inactive,
    /// The Price prices nothing in the catalogue's currency — not as its base
    /// currency and not in `currency_options`.
    CurrencyUnavailable {
        /// What the catalogue sells in.
        expected: String,
        /// The Price's base currency.
        stripe: String,
    },
    /// The Price carries no single amount to compare, which for a flat
    /// subscription price means it is tiered or metered.
    AmountUnreadable {
        /// `billing_scheme`, when Stripe reported one.
        billing_scheme: Option<String>,
    },
    /// **The money fault.** Stripe would debit an amount the catalogue does not
    /// name.
    AmountMismatch {
        /// What the catalogue says, in minor units.
        catalogue_cents: i64,
        /// What Stripe would charge, in minor units.
        stripe_cents: i64,
        /// The currency both figures are in.
        currency: String,
    },
    /// A one-time price sold as a subscription. It would be charged once and
    /// then never renew.
    NotRecurring,
    /// Charged on the wrong cadence — the classic being an annual amount on a
    /// `month` interval, which bills the year's price twelve times.
    IntervalMismatch {
        /// What the term requires.
        expected: &'static str,
        /// What Stripe reported.
        stripe: String,
    },
    /// `interval_count` other than one: a quarterly or biennial charge wearing
    /// a monthly or annual price's clothes.
    IntervalCount {
        /// What Stripe reported.
        count: i64,
    },
    /// A metered price behind a flat tier. It would invoice nothing up front.
    UsageTypeMismatch {
        /// What Stripe reported.
        usage_type: String,
    },
}

impl fmt::Display for PriceFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inactive => formatter.write_str("the Stripe price is archived (`active: false`)"),
            Self::CurrencyUnavailable { expected, stripe } => write!(
                formatter,
                "the Stripe price has no {expected} amount — its base currency is {stripe} and \
                 `currency_options` carries no {expected} entry"
            ),
            Self::AmountUnreadable { billing_scheme } => write!(
                formatter,
                "the Stripe price carries no `unit_amount` to compare (billing_scheme {})",
                billing_scheme.as_deref().unwrap_or("unreported")
            ),
            Self::AmountMismatch {
                catalogue_cents,
                stripe_cents,
                currency,
            } => write!(
                formatter,
                "Stripe would charge {} and the catalogue says {} ({currency})",
                money(*stripe_cents, currency),
                money(*catalogue_cents, currency),
            ),
            Self::NotRecurring => formatter.write_str(
                "the Stripe price is one-time; a subscription bought against it would never renew",
            ),
            Self::IntervalMismatch { expected, stripe } => write!(
                formatter,
                "the Stripe price renews every `{stripe}` and this term requires `{expected}`"
            ),
            Self::IntervalCount { count } => write!(
                formatter,
                "the Stripe price renews every {count} intervals, not every {REQUIRED_INTERVAL_COUNT}"
            ),
            Self::UsageTypeMismatch { usage_type } => write!(
                formatter,
                "the Stripe price is `{usage_type}`, not `{REQUIRED_USAGE_TYPE}`; a flat tier \
                 billed this way invoices nothing up front"
            ),
        }
    }
}

/// `$79.00` from `7900`, for a report a human reads at 02:00.
///
/// Minor units are split with `div_euclid`/`rem_euclid` rather than `/`, which
/// the workspace denies, and it handles a negative amount without printing
/// `$-1.-50`.
fn money(minor: i64, currency: &str) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let magnitude = minor.unsigned_abs();
    let major = magnitude.div_euclid(100);
    let cents = magnitude.rem_euclid(100);
    format!("{sign}{major}.{cents:02} {}", currency.to_ascii_uppercase())
}

/// Where the catalogue's currency was found on the Stripe Price.
enum AmountLookup {
    /// An amount, in the catalogue's currency.
    Found(i64),
    /// The Price prices nothing in that currency.
    NoCurrency,
    /// The right currency, but no single amount to read.
    NoAmount,
}

/// Read the amount this Price would charge in the catalogue's currency.
fn effective_amount(expected: &ExpectedPrice, actual: &StripePrice) -> AmountLookup {
    if actual.currency.eq_ignore_ascii_case(&expected.currency) {
        return actual
            .unit_amount
            .map_or(AmountLookup::NoAmount, AmountLookup::Found);
    }
    // A multi-currency Price (research-pricing.md §4.1) prices the other
    // currencies in `currency_options`, so a base of EUR is not by itself a
    // fault when the USD entry is there.
    actual
        .currency_options
        .iter()
        .find(|(code, _)| code.eq_ignore_ascii_case(&expected.currency))
        .map_or(AmountLookup::NoCurrency, |(_, amount)| {
            AmountLookup::Found(*amount)
        })
}

/// Compare one Stripe Price against one catalogue expectation.
///
/// Returns **every** disagreement rather than the first, because an operator
/// who fixes the amount and re-runs only to be told the interval is also wrong
/// has been made to do the work twice.
///
/// An empty vector is the only clean answer.
#[must_use]
pub fn compare(expected: &ExpectedPrice, actual: &StripePrice) -> Vec<PriceFault> {
    let mut faults = Vec::new();

    if actual.active == Some(false) {
        faults.push(PriceFault::Inactive);
    }

    match effective_amount(expected, actual) {
        AmountLookup::Found(stripe_cents) => {
            let catalogue_cents = i64::from(expected.unit_amount_cents);
            if stripe_cents != catalogue_cents {
                faults.push(PriceFault::AmountMismatch {
                    catalogue_cents,
                    stripe_cents,
                    currency: expected.currency.clone(),
                });
            }
        }
        AmountLookup::NoCurrency => faults.push(PriceFault::CurrencyUnavailable {
            expected: expected.currency.clone(),
            stripe: actual.currency.clone(),
        }),
        AmountLookup::NoAmount => faults.push(PriceFault::AmountUnreadable {
            billing_scheme: actual.billing_scheme.clone(),
        }),
    }

    match actual.recurring_interval.as_deref() {
        None => faults.push(PriceFault::NotRecurring),
        Some(interval) if interval != expected.term.stripe_interval() => {
            faults.push(PriceFault::IntervalMismatch {
                expected: expected.term.stripe_interval(),
                stripe: interval.to_owned(),
            });
        }
        Some(_) => {}
    }

    if let Some(count) = actual.recurring_interval_count
        && count != REQUIRED_INTERVAL_COUNT
    {
        faults.push(PriceFault::IntervalCount { count });
    }

    if let Some(usage_type) = actual.usage_type.as_deref()
        && usage_type != REQUIRED_USAGE_TYPE
    {
        faults.push(PriceFault::UsageTypeMismatch {
            usage_type: usage_type.to_owned(),
        });
    }

    faults
}

// ═══════════════════════════════════════════════════════════════════════════
// Findings
// ═══════════════════════════════════════════════════════════════════════════

/// How bad one finding is.
///
/// Three levels, and `NotRun` is not one of the good ones. It is the honest
/// answer for a price that was never fetched — Stripe unreachable, no key
/// configured, Enterprise — and it must never be rendered as a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceSeverity {
    /// Checked, and the three sources agree.
    Ok,
    /// Not checked. The finding says why.
    NotRun,
    /// Checked, and money would move wrongly.
    Fail,
}

/// Which of the two comparisons a finding came from.
///
/// They are separate checks because their inputs are separate: one reads the
/// database and always runs, the other needs a live Stripe key and a network
/// and usually does not. Merging them would let a clean database make the
/// report look green while nothing had asked Stripe anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceLeg {
    /// The shipped catalogue against the `plan_price` rows checkout resolves
    /// through. Needs the database and nothing else.
    Catalogue,
    /// The shipped catalogue against the Stripe Price that debits the card.
    /// Needs a live key and a network.
    Stripe,
}

impl PriceLeg {
    /// For a log line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Catalogue => "catalogue",
            Self::Stripe => "stripe",
        }
    }
}

/// What the audit concluded about one (plan, term, currency).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriceOutcome {
    /// Stripe agrees with the catalogue on amount, currency and cadence.
    Match {
        /// The `price_…` that was read.
        price_id: String,
    },
    /// The `plan_price` row agrees with the compiled catalogue. Says nothing
    /// whatsoever about Stripe.
    CatalogueRowMatch {
        /// What both say, in minor units.
        cents: i32,
    },
    /// Stripe disagrees. Every disagreement is listed.
    Mismatch {
        /// The `price_…` that was read.
        price_id: String,
        /// Every way it differs.
        faults: Vec<PriceFault>,
    },
    /// `plan_price` disagrees with the compiled catalogue, before Stripe is
    /// consulted at all. Checkout resolves the price through this row, so a
    /// drifted row is sold at the drifted price.
    CatalogueDrift {
        /// What the `plan_price` row says.
        row_cents: i32,
        /// What [`crate::entitlement::Tier`] says.
        catalogue_cents: i32,
    },
    /// The catalogue expects this price and `plan_price` has no active row for
    /// it. Checkout answers `unknown_plan` and the tier cannot be bought.
    NotConfigured,
    /// Stripe holds no price under the identity `plan_price` names.
    NotFound {
        /// How the price was looked up.
        identity: String,
    },
    /// More than one active Stripe price answers to the same lookup key, so
    /// which one Checkout picks is not determined here.
    Ambiguous {
        /// Every `price_…` that answered.
        price_ids: Vec<String>,
    },
    /// Deliberately not audited, with the reason.
    NotAudited {
        /// Why. Always concrete: "Enterprise is quoted per deal", never "n/a".
        why: String,
    },
    /// The fetch did not complete. **Never a pass.**
    Unreachable {
        /// What went wrong, in Stripe's or the transport's own words.
        detail: String,
    },
}

/// One audited price.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceFinding {
    /// Which comparison produced this.
    pub leg: PriceLeg,
    /// `plan.key`.
    pub plan_key: String,
    /// Monthly or annual.
    pub term: Term,
    /// The currency audited.
    pub currency: String,
    /// The Stripe `lookup_key` this price is resolved by.
    pub lookup_key: String,
    /// What was concluded.
    pub outcome: PriceOutcome,
}

impl PriceFinding {
    /// How bad it is.
    #[must_use]
    pub const fn severity(&self) -> PriceSeverity {
        match self.outcome {
            PriceOutcome::Match { .. } | PriceOutcome::CatalogueRowMatch { .. } => {
                PriceSeverity::Ok
            }
            PriceOutcome::Mismatch { .. }
            | PriceOutcome::CatalogueDrift { .. }
            | PriceOutcome::NotConfigured
            | PriceOutcome::NotFound { .. }
            | PriceOutcome::Ambiguous { .. } => PriceSeverity::Fail,
            PriceOutcome::NotAudited { .. } | PriceOutcome::Unreachable { .. } => {
                PriceSeverity::NotRun
            }
        }
    }

    /// `growth annual (usd)`, the subject of every sentence below.
    #[must_use]
    pub fn subject(&self) -> String {
        format!("{} {} ({})", self.plan_key, self.term, self.currency)
    }

    /// What is true, in the operator's own terms.
    #[must_use]
    pub fn statement(&self) -> String {
        let subject = self.subject();
        match &self.outcome {
            PriceOutcome::Match { price_id } => {
                format!("{subject} matches Stripe price {price_id}")
            }
            PriceOutcome::CatalogueRowMatch { cents } => format!(
                "{subject}: the `plan_price` row charges {}, matching the shipped catalogue",
                money(i64::from(*cents), &self.currency),
            ),
            PriceOutcome::Mismatch { price_id, faults } => {
                let detail = faults
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                format!("{subject} does not match Stripe price {price_id}: {detail}")
            }
            PriceOutcome::CatalogueDrift {
                row_cents,
                catalogue_cents,
            } => format!(
                "{subject}: the `plan_price` row charges {} and the shipped catalogue says {}. \
                 Checkout uses the row",
                money(i64::from(*row_cents), &self.currency),
                money(i64::from(*catalogue_cents), &self.currency),
            ),
            PriceOutcome::NotConfigured => format!(
                "{subject} has no active `plan_price` row, so checkout for this tier answers \
                 `unknown_plan`"
            ),
            PriceOutcome::NotFound { identity } => {
                format!("{subject}: Stripe holds no price for {identity}")
            }
            PriceOutcome::Ambiguous { price_ids } => format!(
                "{subject}: {} active Stripe prices answer to `{}` ({})",
                price_ids.len(),
                self.lookup_key,
                price_ids.join(", "),
            ),
            PriceOutcome::NotAudited { why } => {
                format!("{subject} was not compared against Stripe: {why}")
            }
            PriceOutcome::Unreachable { detail } => format!(
                "{subject} was not compared against Stripe: the price could not be read ({detail})"
            ),
        }
    }

    /// What to do about it. `None` when there is nothing to do.
    ///
    /// Mandatory for everything [`PriceSeverity::Fail`], because a price
    /// finding with no remedy is a line an operator reads twice and acts on
    /// never.
    #[must_use]
    pub fn fix(&self) -> Option<String> {
        match &self.outcome {
            PriceOutcome::Match { .. }
            | PriceOutcome::CatalogueRowMatch { .. }
            | PriceOutcome::NotAudited { .. }
            | PriceOutcome::Unreachable { .. } => None,
            PriceOutcome::Mismatch { faults, .. } => Some(format!(
                "A customer buying {} is debited what Stripe says, not what the pricing page \
                 shows. Create a replacement Stripe Price with unit_amount {} and \
                 recurring.interval `{}`, move the `{}` lookup key onto it, and archive the old \
                 one. {}",
                self.subject(),
                Self::catalogue_amount_hint(faults),
                self.term.stripe_interval(),
                self.lookup_key,
                "Until then, stop selling this tier.",
            )),
            PriceOutcome::CatalogueDrift {
                catalogue_cents, ..
            } => Some(format!(
                "Set `plan_price.unit_amount_cents` for ({}, {}, {}) to {}, or change the shipped \
                 catalogue if the row is the intended price. They disagree and only one of them \
                 was shown to the customer.",
                self.plan_key, self.term, self.currency, catalogue_cents,
            )),
            PriceOutcome::NotConfigured => Some(format!(
                "Insert the `plan_price` row for ({}, {}, {}) with lookup_key `{}`, then create \
                 the matching Stripe Price.",
                self.plan_key, self.term, self.currency, self.lookup_key,
            )),
            PriceOutcome::NotFound { .. } => Some(format!(
                "Create a Stripe Price with lookup_key `{}` and recurring.interval `{}`, or point \
                 `plan_price` at the price that already exists. Checkout cannot complete without \
                 it.",
                self.lookup_key,
                self.term.stripe_interval(),
            )),
            PriceOutcome::Ambiguous { .. } => Some(format!(
                "Archive every Stripe Price carrying `{}` except the one that should be sold. \
                 Which one Checkout resolves is not defined while more than one is active.",
                self.lookup_key,
            )),
        }
    }

    /// The catalogue amount to put in a remediation line, when a fault carries
    /// one.
    fn catalogue_amount_hint(faults: &[PriceFault]) -> String {
        faults
            .iter()
            .find_map(|fault| match fault {
                PriceFault::AmountMismatch {
                    catalogue_cents, ..
                } => Some(catalogue_cents.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| "the catalogue amount".to_owned())
    }
}

/// The whole audit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriceAudit {
    /// Every finding, in catalogue order.
    pub findings: Vec<PriceFinding>,
}

impl PriceAudit {
    /// Only the findings from one comparison.
    pub fn leg(&self, leg: PriceLeg) -> impl Iterator<Item = &PriceFinding> {
        self.findings.iter().filter(move |found| found.leg == leg)
    }

    /// `(ok, not run, failed)` for one comparison.
    #[must_use]
    pub fn counts_for(&self, leg: PriceLeg) -> (usize, usize, usize) {
        Self::tally(self.leg(leg))
    }

    /// How many findings are at each severity.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        Self::tally(self.findings.iter())
    }

    fn tally<'a>(findings: impl Iterator<Item = &'a PriceFinding>) -> (usize, usize, usize) {
        let mut ok = 0_usize;
        let mut not_run = 0_usize;
        let mut fail = 0_usize;
        for finding in findings {
            match finding.severity() {
                PriceSeverity::Ok => ok = ok.saturating_add(1),
                PriceSeverity::NotRun => not_run = not_run.saturating_add(1),
                PriceSeverity::Fail => fail = fail.saturating_add(1),
            }
        }
        (ok, not_run, fail)
    }

    /// Did anything fail?
    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity() == PriceSeverity::Fail)
    }

    /// Only the failures.
    pub fn failures(&self) -> impl Iterator<Item = &PriceFinding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity() == PriceSeverity::Fail)
    }

    /// One line for a log or a banner.
    #[must_use]
    pub fn summary(&self) -> String {
        let (ok, not_run, fail) = self.counts();
        format!("{ok} matched, {fail} wrong, {not_run} not compared")
    }
}

/// Judge one `plan_price` row against the compiled catalogue.
///
/// This is the leg that needs no network at all, and it is the one that decides
/// what Checkout sells: `create_checkout_session` resolves the price through
/// this row, so a row an operator edited to $99 sells at $99 however right the
/// Rust table and the pricing page are.
///
/// `row_cents` is `plan_price.unit_amount_cents`; `None` means no active row.
#[must_use]
pub fn judge_catalogue_row(expected: &ExpectedPrice, row_cents: Option<i32>) -> PriceFinding {
    let outcome = match row_cents {
        None => PriceOutcome::NotConfigured,
        Some(cents) if cents == expected.unit_amount_cents => {
            PriceOutcome::CatalogueRowMatch { cents }
        }
        Some(cents) => PriceOutcome::CatalogueDrift {
            row_cents: cents,
            catalogue_cents: expected.unit_amount_cents,
        },
    };
    finding(PriceLeg::Catalogue, expected, outcome)
}

/// Judge what Stripe returned for one expectation.
///
/// `prices` is every **active** price that answered to the identity. Zero is
/// [`PriceOutcome::NotFound`], two or more is [`PriceOutcome::Ambiguous`], and
/// exactly one is compared.
#[must_use]
pub fn judge_stripe(
    expected: &ExpectedPrice,
    identity: &str,
    prices: &[StripePrice],
) -> PriceFinding {
    let outcome = match prices {
        [] => PriceOutcome::NotFound {
            identity: identity.to_owned(),
        },
        [only] => {
            let faults = compare(expected, only);
            if faults.is_empty() {
                PriceOutcome::Match {
                    price_id: only.id.clone(),
                }
            } else {
                PriceOutcome::Mismatch {
                    price_id: only.id.clone(),
                    faults,
                }
            }
        }
        many => PriceOutcome::Ambiguous {
            price_ids: many.iter().map(|price| price.id.clone()).collect(),
        },
    };
    finding(PriceLeg::Stripe, expected, outcome)
}

/// Attach an outcome to the expectation it is about.
#[must_use]
pub fn finding(leg: PriceLeg, expected: &ExpectedPrice, outcome: PriceOutcome) -> PriceFinding {
    PriceFinding {
        leg,
        plan_key: expected.plan_key.clone(),
        term: expected.term,
        currency: expected.currency.clone(),
        lookup_key: expected.lookup_key.clone(),
        outcome,
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::expect_used,
    reason = "a unit test that cannot panic cannot fail"
)]
mod tests {
    use super::*;

    /// A Stripe Price that agrees with the catalogue on Growth monthly.
    fn growth_monthly_json() -> Value {
        serde_json::json!({
            "id": "price_1QGrowthMonthly",
            "object": "price",
            "active": true,
            "billing_scheme": "per_unit",
            "currency": "usd",
            "lookup_key": "growth_monthly_usd",
            "product": "prod_growth",
            "recurring": {
                "interval": "month",
                "interval_count": 1,
                "usage_type": "licensed",
                "aggregate_usage": null,
                "meter": null
            },
            "type": "recurring",
            "unit_amount": 7900,
            "unit_amount_decimal": "7900"
        })
    }

    /// A Stripe Price that agrees with the catalogue on Growth annual.
    fn growth_annual_json() -> Value {
        serde_json::json!({
            "id": "price_1QGrowthAnnual",
            "object": "price",
            "active": true,
            "billing_scheme": "per_unit",
            "currency": "usd",
            "lookup_key": "growth_annual_usd",
            "recurring": { "interval": "year", "interval_count": 1, "usage_type": "licensed" },
            "type": "recurring",
            "unit_amount": 75_600
        })
    }

    fn expect_for(tier: Tier, term: Term) -> ExpectedPrice {
        expected_prices(tier)
            .into_iter()
            .find(|price| price.term == term)
            .expect("every priced tier has both terms")
    }

    // ── the catalogue side ──────────────────────────────────────────────────

    #[test]
    fn the_annual_expectation_is_the_year_and_not_the_displayed_monthly_figure() {
        // Catches: someone "simplifying" the expectation to
        // `annual_monthly_cents`, which would report every correct annual
        // price as a 12× overcharge and pass a real 12× overcharge.
        let annual = expect_for(Tier::GROWTH, Term::Annual);
        assert_eq!(annual.unit_amount_cents, 6_300 * 12);
        assert_eq!(annual.unit_amount_cents, 75_600);
        assert_ne!(
            annual.unit_amount_cents,
            Tier::GROWTH.annual_monthly_cents,
            "the annual Stripe price charges the year, not the display figure"
        );
    }

    #[test]
    fn the_annual_term_requires_a_year_interval() {
        // Catches: expecting `month` for the annual term, which would accept a
        // price that bills $756 twelve times a year.
        assert_eq!(Term::Annual.stripe_interval(), "year");
        assert_eq!(Term::Monthly.stripe_interval(), "month");
    }

    #[test]
    fn every_sellable_tier_expects_two_prices_and_free_expects_none() {
        // Catches: a tier silently dropping out of the audit. A price nobody
        // audits is the whole defect this module exists for.
        for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE] {
            let prices = expected_prices(tier);
            assert_eq!(prices.len(), 2, "{} expects two prices", tier.key);
            assert!(prices.iter().all(|price| price.sold_through_checkout));
        }
        assert!(expected_prices(Tier::FREE).is_empty(), "Free sells nothing");
        assert!(
            expected_prices(Tier::SELF_HOSTED).is_empty(),
            "a self-hosted install has no price"
        );
    }

    #[test]
    fn enterprise_is_expected_but_marked_as_never_sold_through_checkout() {
        // Catches: auditing Enterprise against Stripe and failing every cloud
        // instance for a price research-pricing.md §4.1 says is created per
        // deal — and, the other way, dropping Enterprise from the catalogue
        // silently.
        let prices = expected_prices(Tier::ENTERPRISE);
        assert_eq!(prices.len(), 2);
        assert!(prices.iter().all(|price| !price.sold_through_checkout));
    }

    #[test]
    fn the_lookup_keys_are_the_ones_the_seeder_and_the_spec_use() {
        // Catches: a rename here that silently stops matching the Stripe
        // account, which would report every price as NotFound.
        let monthly = expect_for(Tier::GROWTH, Term::Monthly);
        assert_eq!(monthly.lookup_key, "growth_monthly_usd");
        assert_eq!(
            expect_for(Tier::SCALE, Term::Annual).lookup_key,
            "scale_annual_usd"
        );
    }

    #[test]
    fn the_catalogue_expectation_set_covers_every_cloud_tier_that_has_a_price() {
        let all = catalogue_expectations();
        // Starter, Growth, Scale, Enterprise — two terms each. Free has none.
        assert_eq!(all.len(), 8, "{all:#?}");
        for key in ["starter", "growth", "scale", "enterprise"] {
            assert_eq!(
                all.iter().filter(|price| price.plan_key == key).count(),
                2,
                "{key} must contribute both terms"
            );
        }
        assert!(all.iter().all(|price| price.currency == CATALOGUE_CURRENCY));
    }

    // ── parsing ─────────────────────────────────────────────────────────────

    #[test]
    fn a_real_shaped_price_payload_parses_into_every_field_the_comparison_reads() {
        let price = parse_price(&growth_monthly_json()).expect("a price payload parses");
        assert_eq!(price.id, "price_1QGrowthMonthly");
        assert_eq!(price.lookup_key.as_deref(), Some("growth_monthly_usd"));
        assert_eq!(price.active, Some(true));
        assert_eq!(price.currency, "usd");
        assert_eq!(price.unit_amount, Some(7_900));
        assert_eq!(price.billing_scheme.as_deref(), Some("per_unit"));
        assert_eq!(price.recurring_interval.as_deref(), Some("month"));
        assert_eq!(price.recurring_interval_count, Some(1));
        assert_eq!(price.usage_type.as_deref(), Some("licensed"));
    }

    #[test]
    fn a_tiered_price_parses_with_no_amount_rather_than_with_a_zero() {
        // Catches: `unwrap_or(0)` on `unit_amount`, which would turn the
        // metered email-volume price into "Stripe charges $0.00" — a mismatch
        // that reads like a free tier instead of an unreadable one.
        let value = serde_json::json!({
            "id": "price_metered",
            "object": "price",
            "active": true,
            "billing_scheme": "tiered",
            "currency": "usd",
            "unit_amount": null,
            "recurring": { "interval": "month", "interval_count": 1, "usage_type": "metered" }
        });
        let price = parse_price(&value).expect("parses");
        assert_eq!(price.unit_amount, None);
        assert_eq!(price.billing_scheme.as_deref(), Some("tiered"));
    }

    #[test]
    fn currency_options_are_flattened_and_lowercased() {
        let value = serde_json::json!({
            "id": "price_multi",
            "object": "price",
            "currency": "usd",
            "unit_amount": 7900,
            "currency_options": {
                "EUR": { "unit_amount": 7300 },
                "gbp": { "unit_amount": 6500 },
                "chf": { "unit_amount_decimal": "7000" }
            },
            "recurring": { "interval": "month", "interval_count": 1 }
        });
        let price = parse_price(&value).expect("parses");
        assert!(price.currency_options.contains(&("eur".to_owned(), 7_300)));
        assert!(price.currency_options.contains(&("gbp".to_owned(), 6_500)));
        assert!(
            !price.currency_options.iter().any(|(code, _)| code == "chf"),
            "an option with no integer `unit_amount` carries no amount to compare"
        );
    }

    #[test]
    fn a_payload_that_is_not_a_price_is_refused_rather_than_read_as_one() {
        // Catches: reading a Stripe `error` envelope or a `product` as a price,
        // which with tolerant parsing would produce a price with no amount and
        // a confusing fault instead of a clear refusal.
        let error = serde_json::json!({ "object": "product", "id": "prod_1" });
        assert_eq!(
            parse_price(&error),
            Err(PriceParseError::NotAPrice("product".to_owned()))
        );
        assert_eq!(parse_price(&Value::Null), Err(PriceParseError::NotAnObject));
        assert_eq!(
            parse_price(&serde_json::json!({ "object": "price", "currency": "usd" })),
            Err(PriceParseError::NoId)
        );
        assert_eq!(
            parse_price(&serde_json::json!({ "object": "price", "id": "price_x" })),
            Err(PriceParseError::NoCurrency("price_x".to_owned()))
        );
    }

    #[test]
    fn a_list_with_one_unreadable_entry_fails_rather_than_dropping_it() {
        // Catches: `filter_map` in the list parser, which would turn "two
        // prices answer this lookup key, one of them unreadable" into "exactly
        // one price, and it is fine" — the Ambiguous case disappearing.
        let list = serde_json::json!({
            "object": "list",
            "data": [growth_monthly_json(), { "object": "price", "currency": "usd" }]
        });
        assert_eq!(parse_price_list(&list), Err(PriceParseError::NoId));

        let good = serde_json::json!({ "object": "list", "data": [growth_monthly_json()] });
        assert_eq!(parse_price_list(&good).expect("parses").len(), 1);
        assert_eq!(
            parse_price_list(&serde_json::json!({ "object": "list" })),
            Err(PriceParseError::NotAList)
        );
    }

    // ── the comparison ──────────────────────────────────────────────────────

    #[test]
    fn a_correct_monthly_price_produces_no_faults() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let actual = parse_price(&growth_monthly_json()).expect("parses");
        assert_eq!(compare(&expected, &actual), Vec::new());
    }

    #[test]
    fn a_correct_annual_price_produces_no_faults() {
        let expected = expect_for(Tier::GROWTH, Term::Annual);
        let actual = parse_price(&growth_annual_json()).expect("parses");
        assert_eq!(
            compare(&expected, &actual),
            Vec::new(),
            "$756 once a year is exactly what $63/mo billed annually means"
        );
    }

    #[test]
    fn the_scenario_in_the_work_package_is_caught_and_names_both_amounts() {
        // "Shown $79, recorded as Growth, debited $99 by a stale Stripe price."
        // This is the defect the whole module exists for.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let mut stale = parse_price(&growth_monthly_json()).expect("parses");
        stale.unit_amount = Some(9_900);

        let faults = compare(&expected, &stale);
        assert_eq!(
            faults,
            vec![PriceFault::AmountMismatch {
                catalogue_cents: 7_900,
                stripe_cents: 9_900,
                currency: "usd".to_owned(),
            }]
        );
        let text = faults[0].to_string();
        assert!(text.contains("99.00 USD"), "{text}");
        assert!(text.contains("79.00 USD"), "{text}");
    }

    #[test]
    fn an_annual_amount_on_a_monthly_interval_is_caught() {
        // The twelvefold overcharge: $756 billed every month. The amount is
        // right for the term and the cadence is not, so an amount-only check
        // would pass it.
        let expected = expect_for(Tier::GROWTH, Term::Annual);
        let mut wrong = parse_price(&growth_annual_json()).expect("parses");
        wrong.recurring_interval = Some("month".to_owned());

        assert_eq!(
            compare(&expected, &wrong),
            vec![PriceFault::IntervalMismatch {
                expected: "year",
                stripe: "month".to_owned(),
            }]
        );
    }

    #[test]
    fn a_monthly_price_carrying_the_annual_amount_is_caught() {
        // The other direction, and the one that actually debits the card:
        // $756 every month against a page that says $79.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let mut wrong = parse_price(&growth_monthly_json()).expect("parses");
        wrong.unit_amount = Some(75_600);

        let faults = compare(&expected, &wrong);
        assert!(
            faults.contains(&PriceFault::AmountMismatch {
                catalogue_cents: 7_900,
                stripe_cents: 75_600,
                currency: "usd".to_owned(),
            }),
            "{faults:?}"
        );
    }

    #[test]
    fn every_disagreement_is_reported_and_not_just_the_first() {
        // Catches: an early `return` in `compare`, which would make an operator
        // fix the amount, redeploy, and only then learn the interval is wrong
        // too.
        let expected = expect_for(Tier::STARTER, Term::Monthly);
        let actual = StripePrice {
            id: "price_bad".to_owned(),
            lookup_key: Some("starter_monthly_usd".to_owned()),
            active: Some(false),
            currency: "usd".to_owned(),
            unit_amount: Some(3_900),
            billing_scheme: Some("per_unit".to_owned()),
            currency_options: Vec::new(),
            recurring_interval: Some("year".to_owned()),
            recurring_interval_count: Some(3),
            usage_type: Some("metered".to_owned()),
        };

        let faults = compare(&expected, &actual);
        assert_eq!(faults.len(), 5, "{faults:#?}");
        assert!(faults.contains(&PriceFault::Inactive));
        assert!(faults.contains(&PriceFault::AmountMismatch {
            catalogue_cents: 2_900,
            stripe_cents: 3_900,
            currency: "usd".to_owned(),
        }));
        assert!(faults.contains(&PriceFault::IntervalMismatch {
            expected: "month",
            stripe: "year".to_owned(),
        }));
        assert!(faults.contains(&PriceFault::IntervalCount { count: 3 }));
        assert!(faults.contains(&PriceFault::UsageTypeMismatch {
            usage_type: "metered".to_owned(),
        }));
    }

    #[test]
    fn a_one_time_price_sold_as_a_subscription_is_caught() {
        let expected = expect_for(Tier::SCALE, Term::Monthly);
        let actual = StripePrice {
            id: "price_once".to_owned(),
            currency: "usd".to_owned(),
            unit_amount: Some(19_900),
            recurring_interval: None,
            ..StripePrice::default()
        };
        assert_eq!(compare(&expected, &actual), vec![PriceFault::NotRecurring]);
    }

    #[test]
    fn a_tiered_price_is_unreadable_rather_than_a_zero_charge() {
        let expected = expect_for(Tier::SCALE, Term::Monthly);
        let actual = StripePrice {
            id: "price_tiered".to_owned(),
            currency: "usd".to_owned(),
            unit_amount: None,
            billing_scheme: Some("tiered".to_owned()),
            recurring_interval: Some("month".to_owned()),
            recurring_interval_count: Some(1),
            ..StripePrice::default()
        };
        assert_eq!(
            compare(&expected, &actual),
            vec![PriceFault::AmountUnreadable {
                billing_scheme: Some("tiered".to_owned()),
            }]
        );
    }

    #[test]
    fn a_multi_currency_price_is_read_out_of_currency_options() {
        // research-pricing.md §4.1 sells EUR and GBP through `currency_options`
        // on the same Price. A check that only looked at the base currency
        // would report every such price as a currency mismatch, and an
        // operator would "fix" a correct account.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let actual = StripePrice {
            id: "price_eur_base".to_owned(),
            currency: "eur".to_owned(),
            unit_amount: Some(7_300),
            currency_options: vec![("usd".to_owned(), 7_900)],
            recurring_interval: Some("month".to_owned()),
            recurring_interval_count: Some(1),
            ..StripePrice::default()
        };
        assert_eq!(compare(&expected, &actual), Vec::new());

        // …and when the USD option is missing it is a currency fault, not an
        // amount fault comparing EUR cents to USD cents.
        let mut without_usd = actual;
        without_usd.currency_options = vec![("gbp".to_owned(), 6_500)];
        assert_eq!(
            compare(&expected, &without_usd),
            vec![PriceFault::CurrencyUnavailable {
                expected: "usd".to_owned(),
                stripe: "eur".to_owned(),
            }]
        );
    }

    #[test]
    fn a_missing_active_flag_is_not_reported_as_archived() {
        // The honesty rule at field level: an absent field is not an observed
        // `false`.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let actual = StripePrice {
            id: "price_no_active".to_owned(),
            active: None,
            currency: "usd".to_owned(),
            unit_amount: Some(7_900),
            recurring_interval: Some("month".to_owned()),
            recurring_interval_count: Some(1),
            ..StripePrice::default()
        };
        assert!(!compare(&expected, &actual).contains(&PriceFault::Inactive));
    }

    #[test]
    fn every_catalogue_tier_matches_a_stripe_price_built_from_its_own_numbers() {
        // A round trip over the whole shipped catalogue: build the Stripe
        // object the catalogue implies and assert the comparison is clean.
        // Catches an expectation that is only right for the tier the other
        // tests happen to use.
        let mut checked = 0_usize;
        for expected in catalogue_expectations() {
            let actual = StripePrice {
                id: format!("price_{}", expected.lookup_key),
                lookup_key: Some(expected.lookup_key.clone()),
                active: Some(true),
                currency: expected.currency.clone(),
                unit_amount: Some(i64::from(expected.unit_amount_cents)),
                billing_scheme: Some("per_unit".to_owned()),
                currency_options: Vec::new(),
                recurring_interval: Some(expected.term.stripe_interval().to_owned()),
                recurring_interval_count: Some(1),
                usage_type: Some("licensed".to_owned()),
            };
            assert_eq!(
                compare(&expected, &actual),
                Vec::new(),
                "{} {}",
                expected.plan_key,
                expected.term
            );
            checked = checked.saturating_add(1);
        }
        assert_eq!(
            checked, 8,
            "a loop that ran zero times would pass this test while checking nothing"
        );
    }

    // ── findings ────────────────────────────────────────────────────────────

    #[test]
    fn a_mismatch_is_fatal_and_carries_a_fix_naming_the_lookup_key() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let mut stale = parse_price(&growth_monthly_json()).expect("parses");
        stale.unit_amount = Some(9_900);

        let found = judge_stripe(&expected, "lookup_key growth_monthly_usd", &[stale]);
        assert_eq!(found.severity(), PriceSeverity::Fail);
        let fix = found.fix().expect("a failure names its own fix");
        assert!(fix.contains("growth_monthly_usd"), "{fix}");
        assert!(fix.contains("7900"), "{fix}");
        assert!(
            found.statement().contains("99.00 USD"),
            "{}",
            found.statement()
        );
    }

    #[test]
    fn no_stripe_price_is_a_failure_and_not_a_pass() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let found = judge_stripe(&expected, "lookup_key growth_monthly_usd", &[]);
        assert_eq!(found.severity(), PriceSeverity::Fail);
        assert!(found.fix().is_some());
    }

    #[test]
    fn two_prices_under_one_lookup_key_is_a_failure_because_checkout_picks_one() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let one = parse_price(&growth_monthly_json()).expect("parses");
        let mut two = one.clone();
        two.id = "price_duplicate".to_owned();
        two.unit_amount = Some(9_900);

        let found = judge_stripe(&expected, "lookup_key growth_monthly_usd", &[one, two]);
        assert_eq!(found.severity(), PriceSeverity::Fail);
        assert!(
            found.statement().contains("price_duplicate"),
            "{}",
            found.statement()
        );
    }

    #[test]
    fn an_unreachable_stripe_is_not_run_and_never_ok() {
        // The honesty rule: a check that did not happen is not a pass. If this
        // ever returns Ok, `doctor` exits 0 having compared nothing.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let found = finding(
            PriceLeg::Stripe,
            &expected,
            PriceOutcome::Unreachable {
                detail: "connection refused".to_owned(),
            },
        );
        assert_eq!(found.severity(), PriceSeverity::NotRun);
        assert!(found.statement().contains("not compared"));
        assert!(
            found.fix().is_none(),
            "a check that did not run has no remedy to offer"
        );
    }

    #[test]
    fn a_drifted_plan_price_row_is_fatal_before_stripe_is_consulted() {
        // The row Checkout actually resolves through. $99 in the row against
        // $79 in the catalogue sells at $99 whatever Stripe holds.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let found = judge_catalogue_row(&expected, Some(9_900));
        assert_eq!(found.severity(), PriceSeverity::Fail);
        assert!(
            found.statement().contains("99.00 USD"),
            "{}",
            found.statement()
        );
        assert!(
            found.statement().contains("79.00 USD"),
            "{}",
            found.statement()
        );
        assert!(found.fix().expect("a fix").contains("7900"));
    }

    #[test]
    fn a_missing_plan_price_row_is_fatal_because_checkout_cannot_complete() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let found = judge_catalogue_row(&expected, None);
        assert_eq!(found.severity(), PriceSeverity::Fail);
        assert!(found.statement().contains("unknown_plan"));
    }

    #[test]
    fn a_matching_plan_price_row_is_not_reported_as_a_stripe_pass() {
        // The DB leg agreeing proves nothing about Stripe. It is `Ok` for the
        // catalogue leg and it must be filed under that leg, or a clean
        // `doctor` run would read as "the price is right" while nothing had
        // asked Stripe what the card is debited.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let found = judge_catalogue_row(&expected, Some(7_900));
        assert_eq!(found.severity(), PriceSeverity::Ok);
        assert_eq!(found.leg, PriceLeg::Catalogue);
        assert!(
            !found.statement().to_lowercase().contains("stripe"),
            "the catalogue leg must not claim anything about Stripe: {}",
            found.statement()
        );
    }

    #[test]
    fn the_two_legs_are_counted_separately() {
        // Catches: merging the legs, which would let eight clean `plan_price`
        // rows outvote a Stripe comparison that never ran.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let audit = PriceAudit {
            findings: vec![
                judge_catalogue_row(&expected, Some(7_900)),
                finding(
                    PriceLeg::Stripe,
                    &expected,
                    PriceOutcome::Unreachable {
                        detail: "no key".to_owned(),
                    },
                ),
            ],
        };
        assert_eq!(audit.counts_for(PriceLeg::Catalogue), (1, 0, 0));
        assert_eq!(audit.counts_for(PriceLeg::Stripe), (0, 1, 0));
        assert_eq!(audit.leg(PriceLeg::Stripe).count(), 1);
    }

    #[test]
    fn the_audit_counts_and_summary_agree_with_the_findings() {
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let good = parse_price(&growth_monthly_json()).expect("parses");
        let mut bad = good.clone();
        bad.unit_amount = Some(1);

        let audit = PriceAudit {
            findings: vec![
                judge_stripe(&expected, "id", &[good]),
                judge_stripe(&expected, "id", &[bad]),
                finding(
                    PriceLeg::Stripe,
                    &expected,
                    PriceOutcome::NotAudited {
                        why: "Enterprise is quoted per deal".to_owned(),
                    },
                ),
            ],
        };
        assert_eq!(audit.counts(), (1, 1, 1));
        assert!(audit.has_failures());
        assert_eq!(audit.failures().count(), 1);
        assert_eq!(audit.summary(), "1 matched, 1 wrong, 1 not compared");
    }

    #[test]
    fn an_empty_audit_has_no_failures_but_says_nothing_matched_either() {
        let audit = PriceAudit::default();
        assert!(!audit.has_failures());
        assert_eq!(audit.summary(), "0 matched, 0 wrong, 0 not compared");
    }

    #[test]
    fn money_renders_minor_units_without_dividing() {
        assert_eq!(money(7_900, "usd"), "79.00 USD");
        assert_eq!(money(75_600, "usd"), "756.00 USD");
        assert_eq!(money(5, "usd"), "0.05 USD");
        assert_eq!(money(0, "eur"), "0.00 EUR");
        assert_eq!(money(-150, "usd"), "-1.50 USD");
    }

    #[test]
    fn every_failing_finding_carries_a_fix() {
        // The same invariant `doctor` enforces on the wire, checked at the
        // source so a new outcome cannot ship without a remedy.
        let expected = expect_for(Tier::GROWTH, Term::Monthly);
        let mut bad = parse_price(&growth_monthly_json()).expect("parses");
        bad.unit_amount = Some(1);
        let outcomes = vec![
            judge_stripe(&expected, "id", &[bad]),
            judge_stripe(&expected, "id", &[]),
            judge_stripe(
                &expected,
                "id",
                &[
                    parse_price(&growth_monthly_json()).expect("parses"),
                    parse_price(&growth_monthly_json()).expect("parses"),
                ],
            ),
            judge_catalogue_row(&expected, None),
            judge_catalogue_row(&expected, Some(1)),
        ];
        let mut checked = 0_usize;
        for found in &outcomes {
            assert_eq!(found.severity(), PriceSeverity::Fail, "{found:?}");
            let fix = found.fix().unwrap_or_default();
            assert!(!fix.trim().is_empty(), "no fix on {found:?}");
            checked = checked.saturating_add(1);
        }
        assert_eq!(checked, 5, "the loop must actually have run");
    }
}
