alter table task
    drop constraint task_kind_check,
    add constraint task_kind_check check (kind in ('manual','sequence_step','call','linkedin','follow_up','meeting')),
    add column duration_minutes smallint,
    add column location text,
    add column meeting_url text,
    add constraint task_meeting_fields check (
        (kind = 'meeting' and due_at is not null and duration_minutes is not null
         and duration_minutes between 5 and 480)
        or (kind <> 'meeting' and duration_minutes is null and location is null and meeting_url is null)
    );

create index task_agenda_idx on task (workspace_id, id desc);
