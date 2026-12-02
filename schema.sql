create extension if not exists pgcrypto;

create table if not exists public.memos (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 80),
  content text not null check (char_length(content) between 1 and 2000),
  color text not null default 'rgba(254, 240, 138, 0.9)' check (char_length(color) > 0),
  position integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.memo_credentials (
  memo_id uuid primary key references public.memos(id) on delete cascade,
  password_hash text not null
);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists memos_set_updated_at on public.memos;
create trigger memos_set_updated_at
before update on public.memos
for each row
execute function public.set_updated_at();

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
  if char_length(p_title) < 1 or char_length(p_title) > 80 then
    raise exception 'Invalid title length';
  end if;

  if char_length(p_content) < 1 or char_length(p_content) > 2000 then
    raise exception 'Invalid content length';
  end if;

  if char_length(p_password_hash) < 50 then
    raise exception 'Invalid password hash';
  end if;

  insert into public.memos (title, content, color, position, created_at, updated_at)
  values (
    p_title,
    p_content,
    coalesce(nullif(p_color, ''), 'rgba(254, 240, 138, 0.9)'),
    0,
    now(),
    now()
  )
  returning * into inserted_memo;

  insert into public.memo_credentials (memo_id, password_hash)
  values (inserted_memo.id, p_password_hash);

  return inserted_memo;
end;
$$;

revoke all on function public.create_memo_with_credentials(text, text, text, text)
from public, anon, authenticated;
grant execute on function public.create_memo_with_credentials(text, text, text, text)
to service_role;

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
    execute format('drop policy if exists %I on public.%I', policy.policyname, policy.tablename);
  end loop;
end;
$$;

alter table public.memos enable row level security;
alter table public.memo_credentials enable row level security;

revoke all on schema public from anon, authenticated;
grant usage on schema public to anon, authenticated, service_role;
grant select on public.memos to anon, authenticated;
grant select on public.memo_credentials to service_role;
grant all on public.memos to service_role;
grant all on public.memo_credentials to service_role;

drop policy if exists "Public memos are readable" on public.memos;
create policy "Public memos are readable"
on public.memos
for select
to anon, authenticated
using (true);

drop policy if exists "Public memos deny writes" on public.memos;
create policy "Public memos deny writes"
on public.memos
for insert
to anon, authenticated
with check (false);

drop policy if exists "Public memos deny updates" on public.memos;
create policy "Public memos deny updates"
on public.memos
for update
to anon, authenticated
using (false)
with check (false);

drop policy if exists "Public memos deny deletes" on public.memos;
create policy "Public memos deny deletes"
on public.memos
for delete
to anon, authenticated
using (false);

drop policy if exists "Private memo credentials deny all" on public.memo_credentials;
create policy "Private memo credentials deny all"
on public.memo_credentials
for all
to anon, authenticated
using (false)
with check (false);

create index if not exists memos_created_at_idx
on public.memos (created_at desc);

create index if not exists memos_position_idx
on public.memos (position asc, created_at desc);

-- Server-only request limiting storage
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
  p_scope text,
  p_key text,
  p_window_seconds integer,
  p_limit integer
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  now_time timestamptz := clock_timestamp();
  current_count integer;
begin
  if p_scope is null or p_key is null or p_window_seconds <= 0 or p_limit <= 0 then
    return false;
  end if;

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
  p_scope text,
  p_key text,
  p_window_seconds integer,
  p_limit integer
)
returns boolean
language sql
security definer
set search_path = public
as $$
  select coalesce((
    select request_count <= p_limit
    from public.request_limits
    where scope = p_scope
      and key_hash = p_key
      and window_started + make_interval(secs => p_window_seconds) > clock_timestamp()
  ), true);
$$;

create or replace function public.record_rate_limit(
  p_scope text,
  p_key text,
  p_window_seconds integer
)
returns void
language plpgsql
security definer
set search_path = public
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

-- HMAC-hash-backed administrator sessions
create table if not exists public.admin_sessions (
  token_hash text primary key,
  expires_at timestamptz not null
);

create index if not exists admin_sessions_expires_at_idx
on public.admin_sessions (expires_at);

alter table public.admin_sessions enable row level security;
revoke all on table public.admin_sessions from anon, authenticated;
grant all on table public.admin_sessions to service_role;

create or replace function public.admin_create_session(
  p_token_hash text,
  p_expires_at timestamptz
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if char_length(p_token_hash) <> 64 or p_expires_at <= clock_timestamp() then
    raise exception 'Invalid administrator session';
  end if;
  delete from public.admin_sessions where expires_at <= clock_timestamp();
  insert into public.admin_sessions(token_hash, expires_at)
  values (p_token_hash, p_expires_at);
end;
$$;

create or replace function public.admin_validate_session(p_token_hash text)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.admin_sessions
    where token_hash = p_token_hash
      and expires_at > clock_timestamp()
  );
$$;

create or replace function public.admin_revoke_session(p_token_hash text)
returns void
language sql
security definer
set search_path = public
as $$
  delete from public.admin_sessions where token_hash = p_token_hash;
$$;

revoke all on function public.admin_create_session(text, timestamptz) from public, anon, authenticated;
revoke all on function public.admin_validate_session(text) from public, anon, authenticated;
revoke all on function public.admin_revoke_session(text) from public, anon, authenticated;
grant execute on function public.admin_create_session(text, timestamptz) to service_role;
grant execute on function public.admin_validate_session(text) to service_role;
grant execute on function public.admin_revoke_session(text) to service_role;
