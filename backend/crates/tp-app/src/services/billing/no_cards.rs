//! The same functions in a build without the `billing` feature. Each one refuses.

#![allow(
    clippy::unused_async,
    reason = "the signatures must match the build with the feature"
)]

use tp_db::repo::billing as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::WorkspaceId;

use super::{BillingError, BillingService, Buyer, Ingest};
use crate::entitlement::Tier;

impl BillingService {
    /// Refuses.
    pub async fn checkout(
        &self,
        _workspace: WorkspaceId,
        _buyer: &Buyer,
        _plan_key: &str,
    ) -> Result<String, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn change_plan(
        &self,
        _workspace: WorkspaceId,
        _plan_key: &str,
    ) -> Result<Option<String>, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn portal(&self, _workspace: WorkspaceId) -> Result<String, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn sync(&self, _workspace: WorkspaceId) -> Result<(), BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn check_prices(
        &self,
    ) -> Result<Vec<(Tier, Result<String, BillingError>)>, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn ingest_webhook(
        &self,
        _raw_body: &[u8],
        _header: &str,
    ) -> Result<Ingest, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn process_event(&self, _event_id: &str) -> Result<(), BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn buy_months(
        &self,
        _workspace: WorkspaceId,
        _plan_key: &str,
        _months: i16,
    ) -> Result<String, BillingError> {
        Err(BillingError::Disabled)
    }

    /// Refuses.
    pub async fn settle_payment(&self, _id: u64) -> Result<(), BillingError> {
        Err(BillingError::Disabled)
    }

    /// None.
    pub async fn orders(
        &self,
        _scope: &WorkspaceScope,
        _workspace: WorkspaceId,
    ) -> Result<Vec<repo::PlanOrderRow>, BillingError> {
        Ok(Vec::new())
    }

    /// Refuses.
    pub async fn remind_of_end(&self, _workspace: WorkspaceId) -> Result<(), BillingError> {
        Err(BillingError::Disabled)
    }
}
