alter table workspace_presence
    drop constraint workspace_presence_page_check,
    add constraint workspace_presence_page_check check (page in (
        'overview', 'inbox', 'calendar', 'campaigns', 'leads', 'pipeline', 'automations',
        'social', 'mailboxes', 'warmup', 'placement', 'domains', 'measure', 'team',
        'integrations', 'settings', 'imports', 'verification', 'ai', 'operations',
        'incidents', 'tracking-domains', 'forms', 'discover'
    ));
