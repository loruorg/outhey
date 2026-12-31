//! DNS: resolution for the egress guard, and record retrieval for the
//! deliverability checker.
//!
//! These are two different jobs with two different failure modes, which is why
//! they are two types. [`resolver::GuardResolver`] must return *one* answer set
//! that can be pinned and connected to. [`checker::DnsChecker`] must return
//! *every* resolver's view so a disagreement becomes a finding rather than a
//! coin flip.

pub mod cache;
pub mod checker;
pub mod resolver;

pub use cache::RecordCache;
pub use checker::{DnsChecker, DomainRecords, RecordFetch};
pub use resolver::{Consensus, GuardResolver, MultiResolver, NamedResolver, ResolverAnswer};
