//! Choosing which pool mailboxes exchange warmup mail with which.
//!
//! Naive random pairing produces cliques, repeats, and — worse — a perfectly
//! reciprocal, uniformly-timed exchange graph, which is the machine-detectable
//! shape §3.8 warns about. So selection is deterministic and constrained:
//!
//! * **Never within one sending domain.** Mail between two mailboxes on a
//!   domain you own teaches a receiving provider nothing about external
//!   reputation, and it inflates the pool's apparent size.
//! * **Receive caps.** A mailbox may receive at most
//!   `receive_cap_multiplier ×` its own send volume. A mailbox that receives far
//!   more than it sends is not symmetric traffic.
//! * **Cooldown.** The same pair does not repeat within
//!   [`DEFAULT_COOLDOWN_DAYS`].
//! * **ESP spread.** Partners are stratified towards the pool's own provider
//!   mix rather than defaulting to whichever provider has the most mailboxes.
//! * **Least-paired first.** Ties break on the longest-idle partner, so the
//!   graph fills in evenly rather than reinforcing whoever came first.
//!
//! # Honest framing
//!
//! A fresh self-hosted install's pool contains **only the operator's own
//! mailboxes**. With three mailboxes this is three-way traffic between domains
//! one person owns: weak, correlated signal. [`PoolAssessment`] exists so the UI
//! can say that plainly instead of implying a network.

use crate::ids::MailboxId;
use crate::sequence::spintax::SeedRng;

/// Days before the same pair may be used again. `[PRODUCT]`
pub const DEFAULT_COOLDOWN_DAYS: u32 = 5;

/// A mailbox may receive at most this multiple of its own send volume.
/// `[PRODUCT]`
pub const DEFAULT_RECEIVE_CAP_MULTIPLIER: f64 = 2.0;

/// Distinct partner domains a pool should offer before it stops capping volume.
/// `[PRODUCT]`
///
/// Below this, [`PoolAssessment`] recommends capping volume rather than
/// pretending the pool is bigger than it is.
pub const MIN_PARTNER_DOMAINS_FOR_FULL_VOLUME: usize = 8;

/// A pool member, as pairing sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolMember {
    /// The mailbox.
    pub mailbox: MailboxId,
    /// Its sending domain, lowercased.
    pub domain: String,
    /// Its provider family, e.g. `google`, `microsoft`, `generic`. A string
    /// rather than an enum because the pool cares only about spread, and a new
    /// provider must not require a code change to be spread over.
    pub esp: String,
    /// Whether it is actively participating.
    pub active: bool,
    /// How many warmup messages it has received today.
    pub received_today: u32,
    /// Its own warmup send volume today, which sets its receive cap.
    pub send_volume_today: u32,
    /// Unix seconds of its last received warmup message, for tie-breaking.
    pub last_received_at_unix: i64,
}

impl PoolMember {
    /// The most warmup mail this mailbox should receive today.
    #[must_use]
    pub fn receive_cap(&self, multiplier: f64) -> u32 {
        let cap = (f64::from(self.send_volume_today) * multiplier).floor();
        if cap.is_finite() && (0.0..=f64::from(u32::MAX)).contains(&cap) {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "guarded above: finite, non-negative and inside u32"
            )]
            let cap = cap as u32;
            cap
        } else {
            0
        }
    }

    /// Has it room for another?
    #[must_use]
    pub fn has_capacity(&self, multiplier: f64) -> bool {
        self.received_today < self.receive_cap(multiplier)
    }
}

/// The pairing history the selector needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairHistory {
    /// How many times these two have been paired, ever.
    pub pair_count: u32,
    /// Days since they were last paired, or `None` if never.
    pub days_since_last_pair: Option<u32>,
}

impl PairHistory {
    /// A pair that has never been used.
    #[must_use]
    pub const fn never() -> Self {
        Self {
            pair_count: 0,
            days_since_last_pair: None,
        }
    }
}

/// Pairing tunables. Defaults are `[PRODUCT]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PairingConfig {
    /// Days a pair must rest.
    pub cooldown_days: u32,
    /// Receive-cap multiplier.
    pub receive_cap_multiplier: f64,
    /// Whether to allow pairing inside one sending domain. Off, and there is no
    /// good reason to turn it on; it exists so a single-domain evaluation
    /// install can see warmup work at all, with the caveat displayed.
    pub allow_same_domain: bool,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            cooldown_days: DEFAULT_COOLDOWN_DAYS,
            receive_cap_multiplier: DEFAULT_RECEIVE_CAP_MULTIPLIER,
            allow_same_domain: false,
        }
    }
}

/// Why a candidate was not selected. Returned so "why is warmup only sending
/// three of its eight messages" is answerable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionReason {
    /// It is the sender.
    Self_,
    /// Same sending domain.
    SameDomain,
    /// Not an active participant.
    Inactive,
    /// At its receive cap for today.
    AtReceiveCap,
    /// Paired too recently.
    Cooldown,
}

impl ExclusionReason {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Self_ => "self",
            Self::SameDomain => "same_domain",
            Self::Inactive => "inactive",
            Self::AtReceiveCap => "at_receive_cap",
            Self::Cooldown => "cooldown",
        }
    }
}

/// The outcome of one selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The partners chosen, in send order.
    pub partners: Vec<MailboxId>,
    /// Every candidate that was excluded, and why.
    pub excluded: Vec<(MailboxId, ExclusionReason)>,
    /// How many partners were asked for.
    pub requested: usize,
}

impl Selection {
    /// Did the pool supply everything that was asked for?
    #[must_use]
    pub fn is_satisfied(&self) -> bool {
        self.partners.len() >= self.requested
    }

    /// How many could not be filled.
    #[must_use]
    pub fn shortfall(&self) -> usize {
        self.requested.saturating_sub(self.partners.len())
    }
}

/// Choose up to `count` partners for `sender`.
///
/// Deterministic: the same pool, history and seed always produce the same
/// partners in the same order. The seed only breaks ties among candidates that
/// are otherwise equally good, which is what stops the pool developing a fixed
/// pecking order without making the schedule unreproducible.
#[must_use]
pub fn select_partners(
    sender: &PoolMember,
    pool: &[PoolMember],
    count: usize,
    config: &PairingConfig,
    history: impl Fn(MailboxId, MailboxId) -> PairHistory,
    seed: u64,
) -> Selection {
    let mut excluded = Vec::new();
    let mut candidates: Vec<(&PoolMember, PairHistory)> = Vec::new();

    for member in pool {
        let reason = if member.mailbox == sender.mailbox {
            Some(ExclusionReason::Self_)
        } else if !member.active {
            Some(ExclusionReason::Inactive)
        } else if !config.allow_same_domain && member.domain.eq_ignore_ascii_case(&sender.domain) {
            Some(ExclusionReason::SameDomain)
        } else if !member.has_capacity(config.receive_cap_multiplier) {
            Some(ExclusionReason::AtReceiveCap)
        } else {
            let pair = history(sender.mailbox, member.mailbox);
            match pair.days_since_last_pair {
                Some(days) if days < config.cooldown_days => Some(ExclusionReason::Cooldown),
                _ => None,
            }
        };

        if let Some(reason) = reason {
            excluded.push((member.mailbox, reason));
        } else {
            let pair = history(sender.mailbox, member.mailbox);
            candidates.push((member, pair));
        }
    }

    // Least-paired first, then longest-idle, then by id so the order is total.
    candidates.sort_by(|a, b| {
        a.1.pair_count
            .cmp(&b.1.pair_count)
            .then_with(|| a.0.last_received_at_unix.cmp(&b.0.last_received_at_unix))
            .then_with(|| a.0.mailbox.cmp(&b.0.mailbox))
    });

    let partners = stratify_by_esp(&candidates, count, seed);

    Selection {
        partners,
        excluded,
        requested: count,
    }
}

/// Take `count` candidates while spreading across ESP families.
///
/// Round-robins over the distinct ESPs present, in order of how many candidates
/// each has, so a pool that is 80% Google does not send 80% of its warmup to
/// Google on every single day.
fn stratify_by_esp(
    candidates: &[(&PoolMember, PairHistory)],
    count: usize,
    seed: u64,
) -> Vec<MailboxId> {
    if count == 0 || candidates.is_empty() {
        return Vec::new();
    }

    // Group, preserving the sorted order inside each group.
    let mut groups: Vec<(String, Vec<MailboxId>)> = Vec::new();
    for (member, _) in candidates {
        let esp = member.esp.to_ascii_lowercase();
        match groups.iter_mut().find(|(key, _)| *key == esp) {
            Some((_, members)) => members.push(member.mailbox),
            None => groups.push((esp, vec![member.mailbox])),
        }
    }

    // Rotate the starting group by the seed so the same ESP is not always first.
    let mut rng = SeedRng::new(seed);
    let offset = rng.below(groups.len());
    groups.rotate_left(offset);

    let mut chosen = Vec::with_capacity(count);
    let mut round = 0_usize;
    while chosen.len() < count {
        let mut took_any = false;
        for (_, members) in &groups {
            if chosen.len() >= count {
                break;
            }
            if let Some(mailbox) = members.get(round) {
                chosen.push(*mailbox);
                took_any = true;
            }
        }
        if !took_any {
            break;
        }
        round = round.saturating_add(1);
    }
    chosen
}

/// What a pool can honestly support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolAssessment {
    /// Active participants.
    pub participants: usize,
    /// Distinct sending domains among them.
    pub domains: usize,
    /// Distinct provider families among them.
    pub esps: usize,
    /// The largest daily volume this pool can absorb without violating receive
    /// caps.
    pub sustainable_daily_volume: u32,
    /// Whether the pool is large enough for the configured volume.
    pub sufficient: bool,
    /// The sentence the UI shows. Written here so the honest framing travels
    /// with the number rather than being reconstructed in a template.
    pub caveat: &'static str,
}

/// Assess a pool against a desired per-mailbox daily volume.
#[must_use]
pub fn assess_pool(
    pool: &[PoolMember],
    desired_daily_volume: u32,
    config: &PairingConfig,
) -> PoolAssessment {
    let active: Vec<&PoolMember> = pool.iter().filter(|member| member.active).collect();

    let mut domains: Vec<String> = active
        .iter()
        .map(|member| member.domain.to_ascii_lowercase())
        .collect();
    domains.sort();
    domains.dedup();

    let mut esps: Vec<String> = active
        .iter()
        .map(|member| member.esp.to_ascii_lowercase())
        .collect();
    esps.sort();
    esps.dedup();

    let capacity: u32 = active
        .iter()
        .map(|member| member.receive_cap(config.receive_cap_multiplier))
        .fold(0_u32, u32::saturating_add);
    let sustainable = if active.is_empty() {
        0
    } else {
        capacity
            .checked_div(u32::try_from(active.len()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    };

    let sufficient =
        domains.len() >= MIN_PARTNER_DOMAINS_FOR_FULL_VOLUME && sustainable >= desired_daily_volume;

    let caveat = if active.len() <= 3 {
        "This pool contains only your own mailboxes. Warmup between a handful of domains you \
         own is weak, correlated signal — it builds history, it does not prove placement."
    } else if domains.len() < MIN_PARTNER_DOMAINS_FOR_FULL_VOLUME {
        "Fewer partner domains than the ramp assumes. Volume is capped to match the pool rather \
         than repeating the same pairs."
    } else {
        "Placement is measured inside your own pool. It is not a measurement of where your cold \
         email lands at strangers."
    };

    PoolAssessment {
        participants: active.len(),
        domains: domains.len(),
        esps: esps.len(),
        sustainable_daily_volume: sustainable,
        sufficient,
        caveat,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(domain: &str, esp: &str) -> PoolMember {
        PoolMember {
            mailbox: MailboxId::new(),
            domain: domain.to_owned(),
            esp: esp.to_owned(),
            active: true,
            received_today: 0,
            send_volume_today: 10,
            last_received_at_unix: 0,
        }
    }

    fn never(_a: MailboxId, _b: MailboxId) -> PairHistory {
        PairHistory::never()
    }

    #[test]
    fn a_mailbox_is_never_paired_with_its_own_domain() {
        let sender = member("example.com", "google");
        let same_domain = member("example.com", "microsoft");
        let other = member("other.example", "google");
        let pool = vec![sender.clone(), same_domain.clone(), other.clone()];

        let selection = select_partners(&sender, &pool, 5, &PairingConfig::default(), never, 1);
        assert_eq!(selection.partners, vec![other.mailbox]);
        assert!(
            selection
                .excluded
                .contains(&(same_domain.mailbox, ExclusionReason::SameDomain))
        );
        assert!(
            selection
                .excluded
                .contains(&(sender.mailbox, ExclusionReason::Self_))
        );
    }

    #[test]
    fn inactive_and_full_mailboxes_are_excluded_with_a_reason() {
        let sender = member("sender.example", "google");
        let mut inactive = member("a.example", "google");
        inactive.active = false;
        let mut full = member("b.example", "google");
        full.received_today = 20; // cap is 2 × 10
        let available = member("c.example", "google");
        let pool = vec![
            sender.clone(),
            inactive.clone(),
            full.clone(),
            available.clone(),
        ];

        let selection = select_partners(&sender, &pool, 3, &PairingConfig::default(), never, 1);
        assert_eq!(selection.partners, vec![available.mailbox]);
        assert!(
            selection
                .excluded
                .contains(&(inactive.mailbox, ExclusionReason::Inactive))
        );
        assert!(
            selection
                .excluded
                .contains(&(full.mailbox, ExclusionReason::AtReceiveCap))
        );
        assert!(!selection.is_satisfied());
        assert_eq!(selection.shortfall(), 2);
    }

    #[test]
    fn a_recent_pair_is_on_cooldown() {
        let sender = member("sender.example", "google");
        let recent = member("a.example", "google");
        let rested = member("b.example", "google");
        let pool = vec![sender.clone(), recent.clone(), rested.clone()];

        let recent_id = recent.mailbox;
        let selection = select_partners(
            &sender,
            &pool,
            5,
            &PairingConfig::default(),
            |_from, to| {
                if to == recent_id {
                    PairHistory {
                        pair_count: 1,
                        days_since_last_pair: Some(2),
                    }
                } else {
                    PairHistory::never()
                }
            },
            1,
        );
        assert_eq!(selection.partners, vec![rested.mailbox]);
        assert!(
            selection
                .excluded
                .contains(&(recent_id, ExclusionReason::Cooldown))
        );
    }

    #[test]
    fn a_pair_past_its_cooldown_becomes_available_again() {
        let sender = member("sender.example", "google");
        let partner = member("a.example", "google");
        let pool = vec![sender.clone(), partner.clone()];

        let selection = select_partners(
            &sender,
            &pool,
            1,
            &PairingConfig::default(),
            |_from, _to| PairHistory {
                pair_count: 3,
                days_since_last_pair: Some(DEFAULT_COOLDOWN_DAYS),
            },
            1,
        );
        assert_eq!(selection.partners, vec![partner.mailbox]);
    }

    #[test]
    fn least_paired_partners_come_first() {
        let sender = member("sender.example", "google");
        let often = member("a.example", "google");
        let rarely = member("b.example", "google");
        let pool = vec![sender.clone(), often.clone(), rarely.clone()];

        let often_id = often.mailbox;
        let selection = select_partners(
            &sender,
            &pool,
            1,
            &PairingConfig::default(),
            move |_from, to| PairHistory {
                pair_count: if to == often_id { 12 } else { 1 },
                days_since_last_pair: Some(30),
            },
            1,
        );
        assert_eq!(selection.partners, vec![rarely.mailbox]);
    }

    #[test]
    fn partners_are_spread_across_providers() {
        let sender = member("sender.example", "generic");
        let mut pool = vec![sender.clone()];
        for index in 0..8 {
            pool.push(member(&format!("g{index}.example"), "google"));
        }
        for index in 0..2 {
            pool.push(member(&format!("m{index}.example"), "microsoft"));
        }

        let selection = select_partners(&sender, &pool, 4, &PairingConfig::default(), never, 1);
        assert_eq!(selection.partners.len(), 4);

        let microsoft: Vec<MailboxId> = pool
            .iter()
            .filter(|member| member.esp == "microsoft")
            .map(|member| member.mailbox)
            .collect();
        let chosen_microsoft = selection
            .partners
            .iter()
            .filter(|id| microsoft.contains(id))
            .count();
        assert!(
            chosen_microsoft >= 1,
            "an 80% Google pool must still reach the Microsoft mailboxes"
        );
    }

    #[test]
    fn selection_is_deterministic() {
        let sender = member("sender.example", "google");
        let mut pool = vec![sender.clone()];
        for index in 0..10 {
            pool.push(member(
                &format!("p{index}.example"),
                if index % 2 == 0 {
                    "google"
                } else {
                    "microsoft"
                },
            ));
        }

        let first = select_partners(&sender, &pool, 4, &PairingConfig::default(), never, 42);
        for _ in 0..5 {
            assert_eq!(
                select_partners(&sender, &pool, 4, &PairingConfig::default(), never, 42),
                first
            );
        }
    }

    #[test]
    fn asking_for_nothing_returns_nothing() {
        let sender = member("sender.example", "google");
        let pool = vec![sender.clone(), member("a.example", "google")];
        let selection = select_partners(&sender, &pool, 0, &PairingConfig::default(), never, 1);
        assert!(selection.partners.is_empty());
        assert!(selection.is_satisfied());
    }

    #[test]
    fn a_tiny_pool_is_assessed_honestly() {
        let pool = vec![
            member("a.example", "google"),
            member("b.example", "google"),
            member("c.example", "google"),
        ];
        let assessment = assess_pool(&pool, 40, &PairingConfig::default());
        assert_eq!(assessment.participants, 3);
        assert_eq!(assessment.domains, 3);
        assert!(!assessment.sufficient);
        assert!(
            assessment.caveat.contains("your own mailboxes"),
            "the caveat must say what the pool actually is"
        );
    }

    #[test]
    fn a_pool_large_enough_for_the_volume_is_sufficient() {
        let pool: Vec<PoolMember> = (0..10)
            .map(|index| PoolMember {
                send_volume_today: 40,
                ..member(&format!("d{index}.example"), "google")
            })
            .collect();
        let assessment = assess_pool(&pool, 40, &PairingConfig::default());
        assert!(assessment.domains >= MIN_PARTNER_DOMAINS_FOR_FULL_VOLUME);
        assert_eq!(assessment.sustainable_daily_volume, 80);
        assert!(assessment.sufficient);
        assert!(assessment.caveat.contains("your own pool"));
    }

    #[test]
    fn an_empty_pool_does_not_divide_by_zero() {
        let assessment = assess_pool(&[], 10, &PairingConfig::default());
        assert_eq!(assessment.participants, 0);
        assert_eq!(assessment.sustainable_daily_volume, 0);
        assert!(!assessment.sufficient);
    }
}
