//! Version 1 of the REST surface. One module per resource group.
//!
//! # This file is the route-group registration point
//!
//! It is owned by WP-01 **forever** and pre-written with every module (SPEC.md
//! §5.0 rule 2). A later package writes its handlers in its own module and
//! nothing central changes, so two agents working in parallel never conflict on
//! a registration file.
//!
//! # Why `OpenApiRouter` and not `Router`
//!
//! `utoipa-axum`'s `OpenApiRouter` carries the OpenAPI paths alongside the axum
//! routes, so a handler annotated with `#[utoipa::path(...)]` and registered
//! with `routes!(handler)` appears in `/api/v1/openapi.json` automatically.
//! That is what makes the "public API changes are reflected in openapi.json in
//! the same change" rule mechanical rather than aspirational — nobody has to
//! remember to edit `openapi.rs`, and CI's drift check has nothing to catch.
//!
//! # The shape a module implements
//!
//! ```ignore
//! pub fn routes() -> OpenApiRouter<AppCtx> {
//!     OpenApiRouter::new()
//!         .routes(utoipa_axum::routes!(list_campaigns, create_campaign))
//!         .routes(utoipa_axum::routes!(get_campaign, patch_campaign))
//! }
//! ```
//!
//! Paths are written in full (`/campaigns/{id}`), not nested here, so a module
//! owns its whole URL space and `grep` finds a route from its path.
//!
//! **axum 0.8 path syntax is `/{id}`, not `/:id`.** The old form silently
//! matches a literal path segment instead of capturing.

use utoipa_axum::router::OpenApiRouter;

use crate::AppState;

pub mod agents;
pub mod ai;
pub mod analytics;
pub mod api_keys;
pub mod audit;
pub mod auth;
pub mod automations;
pub mod billing;
pub mod briefs;
pub mod campaigns;
pub mod capacity;
pub mod config;
pub mod contact_tools;
pub mod crm;
pub mod crm_sync;
pub mod custom_fields;
pub mod discover;
pub mod domains;
pub mod enrichment;
pub mod events;
pub mod exports;
pub mod files;
pub mod forms;
pub mod gdpr;
pub mod imports;
pub mod incidents;
pub mod integrations;
pub mod jobs;
pub mod labels;
pub mod lead_lists;
pub mod leads;
pub mod mailbox_oauth;
pub mod mailboxes;
pub mod members;
pub mod messages;
pub mod notifications;
pub mod placement;
pub mod presence;
pub mod provider_tenants;
pub mod providers;
pub mod queue;
pub mod reports;
pub mod search;
pub mod segments;
pub mod sequences;
pub mod signals;
pub mod subsequences;
pub mod suppression;
pub mod system;
pub mod tags;
pub mod templates;
pub mod threads;
pub mod tracking_domains;
pub mod users;
pub mod verification;
pub mod warmup;
pub mod warmup_messages;
pub mod webhooks;
pub mod workspace_groups;
pub mod workspaces;

/// Compose every v1 route group.
///
/// Mounted by [`crate::router`] under `/api/v1`.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .merge(auth::routes())
        .merge(users::routes())
        .merge(workspaces::routes())
        .merge(workspace_groups::routes())
        .merge(members::routes())
        .merge(api_keys::routes())
        .merge(mailboxes::routes())
        .merge(mailbox_oauth::routes())
        .merge(provider_tenants::routes())
        .merge(domains::routes())
        .merge(tracking_domains::routes())
        .merge(warmup::routes())
        .merge(warmup_messages::routes())
        .merge(campaigns::routes())
        .merge(sequences::routes())
        .merge(subsequences::routes())
        .merge(leads::routes())
        .merge(discover::routes())
        .merge(forms::routes())
        .merge(lead_lists::routes())
        .merge(segments::routes())
        .merge(custom_fields::routes())
        .merge(labels::routes())
        .merge(tags::routes())
        .merge(imports::routes())
        .merge(verification::routes())
        .merge(enrichment::routes())
        .merge(suppression::routes())
        .merge(threads::routes())
        .merge(messages::routes())
        .merge(ai::routes())
        .merge(agents::routes())
        .merge(briefs::routes())
        .merge(placement::routes())
        .merge(presence::routes())
        .merge(crm::routes())
        .merge(contact_tools::routes())
        .merge(crm_sync::routes())
        .merge(automations::routes())
        .merge(signals::routes())
        .merge(analytics::routes())
        .merge(reports::routes())
        .merge(webhooks::routes())
        .merge(integrations::routes())
        .merge(billing::routes())
        .merge(jobs::routes())
        .merge(queue::routes())
        .merge(audit::routes())
        .merge(events::routes())
        .merge(exports::routes())
        .merge(gdpr::routes())
        .merge(templates::routes())
        .merge(files::routes())
        .merge(notifications::routes())
        .merge(search::routes())
        .merge(config::routes())
        .merge(capacity::routes())
        .merge(incidents::routes())
        .merge(providers::routes())
        .merge(system::routes())
}
