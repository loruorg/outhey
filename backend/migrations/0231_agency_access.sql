-- A grant can expose a client's identity for workspace selection. It never
-- authorizes changes to the group or selects a tenant for subsequent queries.
create policy workspace_group_staff_read on workspace_group for select to outhey_app
    using (deleted_at is null and exists (
        select 1 from workspace_group_member gm
        where gm.group_id = workspace_group.id and gm.user_id = tp_current_user()
          and gm.revoked_at is null
    ));

create function tp_staff_role(agency uuid, client uuid) returns workspace_role
    language sql stable strict security invoker
    set search_path = pg_catalog, public
as $$
    select gm.role
      from workspace_group_member gm
      join workspace_group g on g.id = gm.group_id
     where gm.group_id = agency and gm.user_id = tp_current_user()
       and gm.revoked_at is null and g.deleted_at is null
       and (gm.all_workspaces or exists (
            select 1 from workspace_group_member_workspace mw
             where mw.group_member_id = gm.id and mw.workspace_id = client
       ))
       and not exists (
            select 1 from member m
             where m.user_id = tp_current_user() and m.removed_at is null
               and m.status = 'suspended' and m.workspace_id in (client, g.admin_workspace_id)
       )
$$;

create policy workspace_staff_read on workspace for select to outhey_app
    using (deleted_at is null and suspended_at is null
           and tp_staff_role(group_id, id) is not null);

-- Both the switcher and the request guard read this set. Billing and
-- ownership transfers still require direct membership.
create function tp_workspace_access()
    returns table(workspace_id uuid, role workspace_role, last_active_at timestamptz)
    language sql stable security invoker
as $$
    select access.id, access.effective_role, access.last_active_at
    from (
        select w.id, m.last_active_at,
               greatest(m.role, tp_staff_role(w.group_id, w.id)) as effective_role
          from workspace w
          left join member m on m.workspace_id = w.id and m.user_id = tp_current_user()
                            and m.removed_at is null
         where w.deleted_at is null and w.suspended_at is null
           and (m.status is null or m.status = 'active')
    ) access
    where access.effective_role is not null
$$;

revoke all on function tp_staff_role(uuid, uuid), tp_workspace_access() from public;
grant execute on function tp_staff_role(uuid, uuid), tp_workspace_access() to outhey_app;
