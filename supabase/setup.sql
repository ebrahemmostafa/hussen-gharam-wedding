-- RSVP backend for the Hussein & Gharam invitation.
-- It shares a Supabase project with another wedding site, so every object here
-- carries an hg_ prefix (or lives in the hg_private schema) and nothing else is touched.
--
-- Step 1: run this whole file once in Supabase: Dashboard -> SQL Editor -> New query -> Run.
-- Step 2: set the passcode in a SEPARATE query (it is never stored in this repo):
--           select hg_private.set_passcode('your-passcode');
-- Safe to run again: it replaces only its own policy and functions and keeps the data.

create extension if not exists pgcrypto with schema extensions;

------------------------------------------------------------------------------
-- Guest replies
------------------------------------------------------------------------------
create table if not exists public.hg_rsvps (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  full_name   text        not null check (char_length(btrim(full_name)) between 1 and 120),
  attending   boolean     not null,
  companions  text[]      not null default '{}'
                          check (coalesce(array_length(companions, 1), 0) <= 10),
  message     text        check (message is null or char_length(message) <= 1000)
);

-- Guests (anon) may only add a reply, never read, edit or delete.
alter table public.hg_rsvps enable row level security;

drop policy if exists "Guests can send an RSVP" on public.hg_rsvps;
create policy "Guests can send an RSVP"
  on public.hg_rsvps for insert
  to anon, authenticated
  with check (true);

revoke all on public.hg_rsvps from anon, authenticated;
grant insert (full_name, attending, companions, message) on public.hg_rsvps to anon, authenticated;

------------------------------------------------------------------------------
-- Passcode, kept in a schema the API does not expose
------------------------------------------------------------------------------
create schema if not exists hg_private;
revoke all on schema hg_private from public, anon, authenticated;

create table if not exists hg_private.admin (
  id            boolean primary key default true check (id),  -- single row
  passcode_hash text not null                                  -- bcrypt, never the passcode
);
create table if not exists hg_private.failed_logins (
  at timestamptz not null default now()
);
revoke all on hg_private.admin, hg_private.failed_logins from public, anon, authenticated;

-- Run by hand in the SQL Editor (as the project owner) to set or change the passcode.
create or replace function hg_private.set_passcode(p_passcode text)
returns void
language sql
security definer
set search_path = hg_private, extensions, pg_temp
as $$
  insert into hg_private.admin (id, passcode_hash)
  values (true, extensions.crypt(p_passcode, extensions.gen_salt('bf', 12)))
  on conflict (id) do update set passcode_hash = excluded.passcode_hash;
  delete from hg_private.failed_logins where true;
$$;
revoke all on function hg_private.set_passcode(text) from public, anon, authenticated;

-- 'ok', 'wrong' or 'locked'. After 10 wrong tries in 15 minutes every try is
-- refused until the window passes, so the code cannot be guessed by brute force.
create or replace function hg_private.check_passcode(p_passcode text)
returns text
language plpgsql
volatile
security definer
set search_path = hg_private, extensions, pg_temp
as $$
declare
  v_hash text;
begin
  delete from hg_private.failed_logins where at < now() - interval '1 day';
  if (select count(*) from hg_private.failed_logins
      where at > now() - interval '15 minutes') >= 10 then
    return 'locked';
  end if;
  select passcode_hash into v_hash from hg_private.admin where id;
  if v_hash is not null and p_passcode is not null
     and extensions.crypt(p_passcode, v_hash) = v_hash then
    return 'ok';
  end if;
  insert into hg_private.failed_logins default values;
  return 'wrong';
end;
$$;
revoke all on function hg_private.check_passcode(text) from public, anon, authenticated;

------------------------------------------------------------------------------
-- What the responses page (rsvp.html) calls.
-- They return {"error": "..."} instead of raising, so failed tries are recorded.
------------------------------------------------------------------------------
drop function if exists public.hg_get_rsvps(text);
drop function if exists public.hg_delete_rsvp(text, bigint);

create function public.hg_get_rsvps(p_passcode text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $$
declare
  v_check text := hg_private.check_passcode(p_passcode);
begin
  if v_check <> 'ok' then
    return jsonb_build_object('error', v_check);
  end if;
  return jsonb_build_object('rows', coalesce(
    (select jsonb_agg(to_jsonb(r) order by r.created_at desc) from public.hg_rsvps r),
    '[]'::jsonb));
end;
$$;

create function public.hg_delete_rsvp(p_passcode text, p_id bigint)
returns jsonb
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $$
declare
  v_check text := hg_private.check_passcode(p_passcode);
begin
  if v_check <> 'ok' then
    return jsonb_build_object('error', v_check);
  end if;
  delete from public.hg_rsvps where id = p_id;
  return jsonb_build_object('deleted', p_id);
end;
$$;

revoke all on function public.hg_get_rsvps(text) from public;
revoke all on function public.hg_delete_rsvp(text, bigint) from public;
grant execute on function public.hg_get_rsvps(text) to anon, authenticated;
grant execute on function public.hg_delete_rsvp(text, bigint) to anon, authenticated;
