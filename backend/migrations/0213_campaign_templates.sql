create table campaign_template (
    id uuid primary key,
    workspace_id uuid not null references workspace(id) on delete cascade,
    name text not null check (char_length(btrim(name)) between 1 and 120),
    subject text not null check (char_length(btrim(subject)) between 1 and 255),
    body_text text not null check (char_length(btrim(body_text)) between 1 and 100000)
);

create unique index campaign_template_names on campaign_template (workspace_id, lower(name));
alter table campaign_template enable row level security;
alter table campaign_template force row level security;
create policy campaign_template_tenant on campaign_template
    using (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
grant select, insert, update, delete on campaign_template to outhey_app;
