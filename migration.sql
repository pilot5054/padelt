-- Existing-database migration for MINDLET
-- Apply only after running the precondition queries below in Supabase SQL Editor.
--
-- Required checks:
-- 1. public.memos exists and has id, title, content, color, position,
--    created_at, updated_at.
-- 2. If public.memos.password_hash exists, it contains bcrypt hashes.
-- 3. Keep a database backup. This migration removes public.memos.password_hash.
-- 4. No application can be writing memos during migration.

do $$
declare
  missing_columns text;
begin
  if to_regclass('public.memos') is null then
    raise exception 'Precondition failed: public.memos does not exist';
  end if;

  select string_agg(required.column_name, ', ')
  into missing_columns
  from (
    values ('id'), ('title'), ('content'), ('color'), ('position'),
           ('created_at'), ('updated_at')
  ) as required(column_name)
  where not exists (
    select 1
    from information_schema.columns
    where table_schema = 'public'
      and table_name = 'memos'
      and column_name = required.column_name
  );

  if missing_columns is not null then
    raise exception 'Precondition failed: public.memos missing columns: %', missing_columns;
  end if;
end;
$$;

create table if not exists public.memo_credentials (
  memo_id uuid primary key references public.memos(id) on delete cascade,
  password_hash text not null
);

-- Preserve existing bcrypt hashes before removing the public column.
do $$
begin
  if exists (
    select 1
    from information_schema.columns
    where table_schema = 'public'
      and table_name = 'memos'
      and column_name = 'password_hash'
  ) then
    insert into public.memo_credentials (memo_id, password_hash)
    select m.id, m.password_hash
    from public.memos m
    where m.password_hash is not null
      and char_length(m.password_hash) >= 50
    on conflict (memo_id) do update
    set password_hash = excluded.password_hash;

    -- Detect missing or conflicting credentials before destructive change.
    if exists (
      select 1
      from public.memos m
      left join public.memo_credentials c on c.memo_id = m.id
      where m.password_hash is not null
        and c.memo_id is null
    ) then
      raise exception 'Credential migration failed: missing memo credentials';
    end if;

    alter table public.memos drop column password_hash;
  end;
end;
$$;

-- Remove every existing policy from the two memo tables, then recreate only
-- the intended public-read and private/deny policies.
do $$
declare
  policy record;
begin
  for policy in
    select policyname, tablename
    from pg_policies
    where schemaname = 'public'
      and tablename in ('memos', 'memo_credentials')
  loop
    execute format(
      'drop policy if exists %I on public.%I',
      policy.policyname,
      policy.tablename
    );
  end loop;
end;
$$;

alter table public.memos enable row level security;
alter table public.memo_credentials enable row level security;

revoke all on table public.memos from anon, authenticated;
revoke all on table public.memo_credentials from anon, authenticated;
grant select on table public.memos to anon, authenticated;
grant all on table public.memos to service_role;
grant all on table public.memo_credentials to service_role;

create policy "Public memos are readable"
on public.memos for select to anon, authenticated using (true);

create policy "Public memos deny inserts"
on public.memos for insert to anon, authenticated with check (false);

create policy "Public memos deny updates"
on public.memos for update to anon, authenticated
using (false) with check (false);

create policy "Public memos deny deletes"
on public.memos for delete to anon, authenticated using (false);

create policy "Private memo credentials deny all"
on public.memo_credentials for all to anon, authenticated
using (false) with check (false);

-- These statements are expected to match a server-only RPC implementation.
-- service_role remains the only execution role.
create or replace function public.create_memo_with_credentials(
  p_title text,
  p_content text,
  p_password_hash text,
  p_color text default 'rgba(254, 240, 138, 0.9)'
)
returns public.memos
language plpgsql
security definer
set search_path = public
as $$
declare
  inserted_memo public.memos;
begin
  if char_length(p_title) < 1 or char_length(p_title) > 80
     or char_length(p_content) < 1 or char_length(p_content) > 2000
     or char_length(p_password_hash) < 50 then
    raise exception 'Invalid memo data';
  end if;

  insert into public.memos(title, content, color, position, created_at, updated_at)
  values (p_title, p_content, p_color, 0, now(), now())
  returning * into inserted_memo;

  insert into public.memo_credentials(memo_id, password_hash)
  values (inserted_memo.id, p_password_hash);

  return inserted_memo;
end;
$$;

revoke all on function public.create_memo_with_credentials(text, text, text, text)
from public, anon, authenticated;
grant execute on function public.create_memo_with_credentials(text, text, text, text)
to service_role;

-- Server-only request-limit storage and atomic RPC helpers.
create table if not exists public.request_limits (
  scope text not null,
  key_hash text not null,
  window_started timestamptz not null,
  request_count integer not null default 0,
  primary key (scope, key_hash)
);

alter table public.request_limits enable row level security;
revoke all on table public.request_limits from anon, authenticated;
grant all on table public.request_limits to service_role;

create or replace function public.consume_rate_limit(
  p_scope text, p_key text, p_window_seconds integer, p_limit integer
)
returns boolean language plpgsql security definer set search_path = public
as $$
declare
  now_time timestamptz := clock_timestamp();
  current_count integer;
begin
  insert into public.request_limits(scope, key_hash, window_started, request_count)
  values (p_scope, p_key, now_time, 1)
  on conflict (scope, key_hash) do update
  set request_count = case
        when public.request_limits.window_started + make_interval(secs => p_window_seconds) <= now_time
        then 1
        else public.request_limits.request_count + 1
      end,
      window_started = case
        when public.request_limits.window_started + make_interval(secs => p_window_seconds) <= now_time
        then now_time
        else public.request_limits.window_started
      end
  returning public.request_limits.request_count into current_count;
  return current_count <= p_limit;
end;
$$;

create or replace function public.check_rate_limit(
  p_scope text, p_key text, p_window_seconds integer, p_limit integer
)
returns boolean language sql security definer set search_path = public
as $$
  select coalesce((
    select request_count <= p_limit
    from public.request_limits
    where scope = p_scope and key_hash = p_key
      and window_started + make_interval(secs => p_window_seconds) > clock_timestamp()
  ), true);
$$;

create or replace function public.record_rate_limit(
  p_scope text, p_key text, p_window_seconds integer
)
returns void language plpgsql security definer set search_path = public
as $$
declare
  now_time timestamptz := clock_timestamp();
begin
  insert into public.request_limits(scope, key_hash, window_started, request_count)
  values (p_scope, p_key, now_time, 1)
  on conflict (scope, key_hash) do update
  set request_count = case
        when public.request_limits.window_started + make_interval(secs => p_window_seconds) <= now_time
        then 1
        else public.request_limits.request_count + 1
      end,
      window_started = case
        when public.request_limits.window_started + make_interval(secs => p_window_seconds) <= now_time
        then now_time
        else public.request_limits.window_started
      end;
end;
$$;

revoke all on function public.consume_rate_limit(text, text, integer, integer) from public, anon, authenticated;
revoke all on function public.check_rate_limit(text, text, integer, integer) from public, anon, authenticated;
revoke all on function public.record_rate_limit(text, text, integer) from public, anon, authenticated;
grant execute on function public.consume_rate_limit(text, text, integer, integer) to service_role;
grant execute on function public.check_rate_limit(text, text, integer, integer) to service_role;
grant execute on function public.record_rate_limit(text, text, integer) to service_role;

-- Server-only HMAC-hash-backed administrator sessions.
create table if not exists public.admin_sessions (
  token_hash text primary key,
  expires_at timestamptz not null
);

alter table public.admin_sessions enable row level security;
revoke all on table public.admin_sessions from anon, authenticated;
grant all on table public.admin_sessions to service_role;

create or replace function public.admin_create_session(
  p_token_hash text, p_expires_at timestamptz
)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if char_length(p_token_hash) <> 64 or p_expires_at <= clock_timestamp() then
    raise exception 'Invalid administrator session';
  end if;
  delete from public.admin_sessions where expires_at <= clock_timestamp();
  insert into public.admin_sessions(token_hash, expires_at) values (p_token_hash, p_expires_at);
end;
$$;

create or replace function public.admin_validate_session(p_token_hash text)
returns boolean language sql security definer set search_path = public
as $$
  select exists (
    select 1 from public.admin_sessions
    where token_hash = p_token_hash and expires_at > clock_timestamp()
  );
$$;

create or replace function public.admin_revoke_session(p_token_hash text)
returns void language sql security definer set search_path = public
as $$
  delete from public.admin_sessions where token_hash = p_token_hash;
$$;

revoke all on function public.admin_create_session(text, timestamptz) from public, anon, authenticated;
revoke all on function public.admin_validate_session(text) from public, anon, authenticated;
revoke all on function public.admin_revoke_session(text) from public, anon, authenticated;
grant execute on function public.admin_create_session(text, timestamptz) to service_role;
grant execute on function public.admin_validate_session(text) to service_role;
grant execute on function public.admin_revoke_session(text) to service_role;
