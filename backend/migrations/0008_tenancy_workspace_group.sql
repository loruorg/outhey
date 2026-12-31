-- 0008_tenancy_workspace_group.sql

create table workspace_group (
    id                  uuid        primary key,
    name                text        not null check (length(btrim(name)) between 1 and 80),
    -- The group's control plane: `owner` here is what authorises group-wide keys
    -- and group member grants (design-api §4.5.1, §2.5).
    admin_workspace_id  uuid        not null references workspace(id) on delete restrict,
    created_by_user_id  uuid        references app_user(id) on delete set null,
    deleted_at          timestamptz,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now()
);
create unique index workspace_group_admin_workspace_key
    on workspace_group (admin_workspace_id) where deleted_at is null;

create trigger workspace_group_touch before update on workspace_group
    for each row execute function tp_touch_updated_at();

-- Deferred FK from §6.1.
alter table workspace add constraint workspace_group_fkey
    foreign key (group_id) references workspace_group(id) on delete set null;

create table workspace_group_member (
    id                 uuid        primary key,
    group_id           uuid        not null references workspace_group(id) on delete cascade,
    user_id            uuid        not null references app_user(id) on delete cascade,
    role               workspace_role not null check (role <> 'owner'),
    -- true follows the group: workspaces added later are covered automatically.
    all_workspaces     boolean     not null default false,
    granted_by_user_id uuid        references app_user(id) on delete set null,
    revoked_at         timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);
create unique index workspace_group_member_key
    on workspace_group_member (group_id, user_id) where revoked_at is null;
create index workspace_group_member_user_idx on workspace_group_member (user_id) where revoked_at is null;

create trigger workspace_group_member_touch before update on workspace_group_member
    for each row execute function tp_touch_updated_at();

-- The explicit workspace list used when all_workspaces = false.
create table workspace_group_member_workspace (
    group_member_id uuid not null references workspace_group_member(id) on delete cascade,
    workspace_id    uuid not null references workspace(id) on delete cascade,
    created_at      timestamptz not null default now(),
    primary key (group_member_id, workspace_id)
);
create index workspace_group_member_workspace_ws_idx
    on workspace_group_member_workspace (workspace_id);

alter table workspace_group enable row level security;
alter table workspace_group force  row level security;
create policy workspace_group_visible on workspace_group for all to public
    using (
            id = tp_current_workspace_group()
         or exists (select 1 from member m
                     where m.workspace_id = workspace_group.admin_workspace_id
                       and m.user_id      = tp_current_user()
                       and m.removed_at is null)
    )
    with check (
         exists (select 1 from member m
                  where m.workspace_id = workspace_group.admin_workspace_id
                    and m.user_id      = tp_current_user()
                    and m.role         = 'owner'
                    and m.removed_at is null)
    );

alter table workspace_group_member enable row level security;
alter table workspace_group_member force  row level security;
-- GUC comparisons only: workspace_group references this table's parent, so a
-- reference back to workspace_group would be a cycle (§1.5). "Is the caller an
-- owner of the group's admin workspace" is checked by the handler, which is
-- `S:owner` on every mutating group endpoint (design-api §4.3).
create policy workspace_group_member_visible on workspace_group_member for all to public
    using      (user_id = tp_current_user() or group_id = tp_current_workspace_group())
    with check (group_id = tp_current_workspace_group());

alter table workspace_group_member_workspace enable row level security;
alter table workspace_group_member_workspace force row level security;
create policy workspace_group_member_workspace_visible
    on workspace_group_member_workspace for all to public
    using (exists (select 1 from workspace_group_member g
                    where g.id = workspace_group_member_workspace.group_member_id))
    with check (exists (select 1 from workspace_group_member g
                         where g.id = workspace_group_member_workspace.group_member_id));

insert into rls_exempt_table (table_name, reason) values
    ('workspace_group', 'Spans workspaces by definition; scoped by group membership and by owner of '
                        'the group admin workspace.'),
    ('workspace_group_member', 'Spans workspaces by definition; scoped by group and by admin-workspace role.'),
    ('workspace_group_member_workspace', 'Join table; visibility inherited from workspace_group_member, '
                                         'whose own policy applies inside the EXISTS.');

grant select, insert, update, delete on
    workspace_group, workspace_group_member, workspace_group_member_workspace to outhey_app;
grant select on workspace_group, workspace_group_member to outhey_analytics_ro;
