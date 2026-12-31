-- ---------------------------------------------------------------------------
-- MERGE FIX: slice 50 wrote its own policy text
-- (`tp_current_workspace()`, policy name `<t>_tenant`).
-- That form raises `invalid input syntax for type uuid` on a pooled connection
-- whose GUC was reset to the empty string, and it gives this slice a policy
-- naming convention no other slice uses. Both are fixed by calling the canonical
-- helper from 0001, which is also idempotent — so the partitions already created
-- and hardened by 0123 are simply left alone.
-- ---------------------------------------------------------------------------
do $$
declare
    t text;
begin
    foreach t in array array[
        'scheduled_send','send_attempt','send_decision','smtp_transcript',
        'message','message_raw','message_attachment',
        'thread','thread_participant','message_identifier','message_reference',
        'thread_match_candidate','thread_assignment','thread_note','reply_macro',
        'scheduled_message',
        'classification','classification_correction','classification_rule','out_of_office',
        'inbound_artifact','bounce','complaint',
        'message_event','tracked_link','unsubscribe'
    ] loop
        perform tp_apply_tenant_rls(t::regclass);
        execute format('grant select, insert, update, delete on %I to outhey_app', t);
    end loop;

    -- Partitions created before this migration (all of them, on a fresh install:
    -- 0123 runs first) need RLS of their own, because a partition does not inherit
    -- it and can be addressed directly.
    for t in
        select c.relname
          from pg_class c
          join pg_inherits i on i.inhrelid = c.oid
          join pg_class p on p.oid = i.inhparent
         where p.relname in ('message','message_raw','message_attachment','message_event')
    loop
        perform tp_apply_tenant_rls(t::regclass);
        execute format('grant select, insert, update, delete on %I to outhey_app', t);
    end loop;
end;
$$;

-- The one table in this slice that is NOT workspace-scoped: a global, read-only rule set.
grant select on scheduled_send_transition to outhey_app;

-- Partition runway for the four messaging tables, created by the hardened path.
select tp_maintain_partitions();
