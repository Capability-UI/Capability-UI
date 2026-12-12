-- Grantbound 0.3.0 receipt columns for hosts that already applied 001_grantbound_initial.sql.
alter table gb_receipts add column if not exists operation text;
alter table gb_receipts add column if not exists resource_refs jsonb;
alter table gb_receipts alter column input_hash drop not null;
insert into gb_subjects (id, subject_type, authenticated, attributes)
values ('anonymous', 'service', false, '{}'::jsonb)
on conflict (id) do nothing;
