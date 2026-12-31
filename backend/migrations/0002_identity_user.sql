-- 0002_identity_user.sql

create table app_user (
    id                        uuid        primary key,
    email                     text        not null
        check (length(email) between 3 and 254)
        check (email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'),
    -- Uniqueness, lookup and lockout all key on the normalised form. Generated,
    -- so no code path can normalise differently from the index.
    email_normalized          text        not null
        generated always as (lower(btrim(email))) stored,
    email_verified_at         timestamptz,
    name                      text        not null
        check (length(btrim(name)) between 1 and 120),
    avatar_file_id            uuid,                              -- §13 cross-slice
    locale                    text        not null default 'en'
        check (locale ~ '^[a-z]{2}(-[A-Z]{2})?$'),
    timezone                  text        not null default 'UTC'
        check (length(timezone) between 1 and 64),

    -- Argon2id PHC string, e.g. $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>.
    -- NULL for an SSO-only user who has never set a password. The CHECK pins the
    -- algorithm: a bcrypt or plain-SHA hash cannot be written here by accident,
    -- and the parameters travel inside the string so `m`/`t` can be raised and
    -- rehashed on next login (design-backend §11.1).
    password_hash             text
        check (password_hash is null or password_hash like '$argon2id$%'),
    password_updated_at       timestamptz,
    must_change_password      boolean     not null default false,
    sso_only                  boolean     not null default false,

    -- Operator flag. The first bootstrap user gets it; it gates /system/* and
    -- instance-level audit reads, never anything workspace-scoped.
    is_instance_admin         boolean     not null default false,

    status                    text        not null default 'active'
        check (status in ('active', 'suspended')),
    suspended_at              timestamptz,
    suspension_reason         text,

    last_active_workspace_id  uuid,                              -- FK added in 0004, after workspace exists
    last_login_at             timestamptz,
    last_seen_at              timestamptz,

    -- Soft delete: POST /users/me/delete is a 30-day grace (design-api §4.2).
    scheduled_deletion_at     timestamptz,
    deleted_at                timestamptz,

    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),

    constraint app_user_sso_only_has_no_password
        check (not sso_only or password_hash is null),
    constraint app_user_suspension_is_consistent
        check ((status = 'suspended') = (suspended_at is not null)),
    constraint app_user_deletion_order
        check (deleted_at is null or scheduled_deletion_at is not null)
);

-- Live addresses are unique; a soft-deleted user releases its address (§11).
create unique index app_user_email_key
    on app_user (email_normalized) where deleted_at is null;

-- Login: one index hit on the normalised address, deleted rows excluded.
create index app_user_active_idx
    on app_user (email_normalized) where deleted_at is null and status = 'active';

-- The deletion sweeper and the "grace period ending" notifier.
create index app_user_scheduled_deletion_idx
    on app_user (scheduled_deletion_at) where scheduled_deletion_at is not null and deleted_at is null;

create trigger app_user_touch before update on app_user
    for each row execute function tp_touch_updated_at();

grant select, insert, update, delete on app_user to outhey_app;
grant select on app_user to outhey_analytics_ro;

-- 0002_identity_user.sql
alter table app_user enable row level security;
alter table app_user force  row level security;

create policy app_user_self on app_user for all to public
    using      (tp_is_system() or id = tp_current_user())
    with check (tp_is_system() or id = tp_current_user());


create table user_notification_preference (
    user_id                    uuid        primary key
        references app_user(id) on delete cascade,
    positive_reply_email       boolean     not null default true,
    positive_reply_in_app      boolean     not null default true,
    positive_reply_sound       boolean     not null default false,
    mailbox_disconnected_email boolean     not null default true,
    dns_broken_email           boolean     not null default true,
    bounce_spike_email         boolean     not null default true,
    campaign_completed_email   boolean     not null default false,
    agent_approval_email       boolean     not null default true,
    weekly_digest_email        boolean     not null default true,
    digest_day                 text        not null default 'mon'
        check (digest_day in ('mon','tue','wed','thu','fri','sat','sun')),
    -- Wall-clock, interpreted in app_user.timezone. A timestamptz would be wrong here.
    quiet_hours_start          time,
    quiet_hours_end            time,
    new_device_email           boolean     not null default true,
    security_alert_email       boolean     not null default true,
    updated_at                 timestamptz not null default now(),

    constraint user_notification_preference_quiet_hours_paired
        check ((quiet_hours_start is null) = (quiet_hours_end is null))
);

create trigger user_notification_preference_touch before update on user_notification_preference
    for each row execute function tp_touch_updated_at();

alter table user_notification_preference enable row level security;
alter table user_notification_preference force  row level security;
create policy user_notification_preference_self on user_notification_preference for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('user_notification_preference', 'Per-user, instance-global; keyed to app_user.');

grant select, insert, update, delete on user_notification_preference to outhey_app;
