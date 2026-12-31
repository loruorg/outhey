-- A share link can name a campaign, not only a saved analytics view.
--
-- `report_share_link` (0143) was written for the scheduled-report feature, so
-- its subject is `saved_view_id uuid not null references analytics_view(id)`.
-- The share surface the product actually advertises is a different one:
-- design-api.md §4.10.1 lists `POST /campaigns/{id}/share` and §6.5 lists
-- `GET /s/{token}` — "read-only shared campaign report … aggregate metrics,
-- step performance, and timeline". A campaign is not an `analytics_view` row
-- and creating a throwaway view per share would mean every shared campaign
-- also appeared in the workspace's saved-views picker.
--
-- So the subject becomes a choice of exactly one of two, enforced by a check
-- rather than by convention. `num_nonnulls(...) = 1` is the whole rule: a row
-- with neither has nothing to render, and a row with both has two answers to
-- "what is this a report on" and the reader would have to pick — which is the
-- shape of bug that ends with a link rendering the wrong tenant's numbers.
--
-- `on delete cascade` on `campaign_id` is load-bearing for a security property,
-- not tidiness. `public::share` must answer identically for an unknown token
-- and for a valid token whose campaign is gone, or the endpoint becomes an
-- oracle for which campaign ids ever existed. Cascading means a hard-deleted
-- campaign takes its share links with it and the lookup misses, which is the
-- same code path as a token nobody minted. (A *soft*-deleted campaign —
-- `campaign.deleted_at` — leaves the row behind, so the reader also filters on
-- `deleted_at is null`; the two together cover both deletions.)
--
-- Dropping NOT NULL from `saved_view_id` widens what the table accepts and so
-- rewrites nothing: every row already stored satisfies the new check, and there
-- are no rows anyway — nothing in `backend/crates` referenced either of 0143's
-- share tables before this change.

alter table report_share_link
    add column campaign_id uuid references campaign(id) on delete cascade;

alter table report_share_link
    alter column saved_view_id drop not null;

alter table report_share_link
    add constraint report_share_link_one_subject
    check (num_nonnulls(saved_view_id, campaign_id) = 1);

-- Listing one campaign's links, newest first: `GET /campaigns/{id}/shares`.
--
-- Partial on `campaign_id is not null` and nothing else. That predicate excludes
-- saved-view rows, which this index can never serve; it deliberately does **not**
-- exclude revoked links, because the listing returns them — an operator needs to
-- see that a link was turned off and when, and a listing that hid revoked rows
-- would be indistinguishable from one whose audit trail had been deleted.
-- `report_share_link_live_idx` (0143) is the one that filters on `revoked_at`,
-- and it answers the different question "what is still live".
create index report_share_link_campaign_idx
    on report_share_link (workspace_id, campaign_id, created_at desc)
    where campaign_id is not null;
