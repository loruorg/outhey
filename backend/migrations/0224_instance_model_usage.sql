-- A shared key has one budget across workers and tenants. Keep no prompts,
-- workspace IDs or credentials in this counter.
create table instance_model_usage (
    month_start date primary key check (extract(day from month_start) = 1),
    calls bigint not null check (calls >= 0)
);
insert into rls_exempt_table (table_name, reason) values
    ('instance_model_usage', 'Global monthly request count for the instance model key. Contains no tenant data.');
grant select, insert, update on instance_model_usage to outhey_app;
