-- EduVerse v6 · Supabase → SQL Editor: толық көшіріп Run басыңыз. Қайта іске қосуға болады (қауіпсіз).
create extension if not exists pgcrypto with schema extensions;

-- 1) Негізгі кесте
create table if not exists docs(
  col  text not null,
  id   text not null,
  uid  uuid not null default auth.uid(),
  data jsonb not null default '{}',
  t    timestamptz not null default now(),
  primary key(col,id)
);
create index if not exists docs_col_t on docs(col,t desc);
alter table docs enable row level security;

-- 2) Рөлдер (admin / moderator). Жазбасы жоқ адам = қарапайым қолданушы
create table if not exists roles(
  user_id uuid primary key references auth.users(id) on delete cascade,
  role    text not null check (role in ('admin','moderator'))
);
alter table roles enable row level security;

-- 3) Құпия қауымдастық парольдері (клиентке мүлде көрінбейді, тек төмендегі функциялар арқылы)
create table if not exists comm_secrets(cid text primary key, pass text not null);
alter table comm_secrets enable row level security;

create or replace function public.is_admin() returns boolean language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.roles where user_id = auth.uid() and role = 'admin')
$$;
create or replace function public.is_mod() returns boolean language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.roles where user_id = auth.uid() and role in ('admin','moderator'))
$$;
create or replace function public.is_member(c text) returns boolean language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.docs where col = 'members' and id = c || '_' || auth.uid()::text)
$$;
create or replace function public.is_priv(c text) returns boolean language sql security definer stable set search_path = public as $$
  select exists(select 1 from public.comm_secrets where cid = c)
$$;

create or replace function public.make_private(p_cid text, p_pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if auth.uid() is null then raise exception 'not authenticated'; end if;
  if length(coalesce(p_pw,'')) < 4 then raise exception 'password too short'; end if;
  if not exists(select 1 from docs where col = 'comms' and id = p_cid and uid = auth.uid()) then
    raise exception 'not the owner';
  end if;
  insert into comm_secrets(cid, pass) values (p_cid, crypt(p_pw, gen_salt('bf')))
  on conflict (cid) do update set pass = excluded.pass;
end $$;

create or replace function public.join_private(p_cid text, p_pw text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare h text;
begin
  if auth.uid() is null then return false; end if;
  select pass into h from comm_secrets where cid = p_cid;
  if h is null or h <> crypt(p_pw, h) then return false; end if;
  insert into docs(col, id, uid, data)
  values ('members', p_cid || '_' || auth.uid()::text, auth.uid(),
          jsonb_build_object('c', p_cid, 'u', auth.uid()::text, 't', (extract(epoch from now()) * 1000)::bigint))
  on conflict (col, id) do nothing;
  return true;
end $$;

revoke all on function public.make_private(text,text), public.join_private(text,text) from public, anon;
grant execute on function public.make_private(text,text), public.join_private(text,text) to authenticated;

-- Саясат функцияларына орындау рұқсаты (кейбір жобаларда әдепкіде жабық болады)
grant execute on function public.is_admin(), public.is_mod(), public.is_member(text), public.is_priv(text) to anon, authenticated;

-- 4) Қауіпсіздік ережелері (RLS)
drop policy if exists docs_select on docs; drop policy if exists docs_insert on docs;
drop policy if exists docs_update on docs; drop policy if exists docs_delete on docs;

-- Көру: чаттарды (msgs) тек екі қатысушы; құпия қауымдастық посттары мен пікірлерін тек мүшелері
create policy docs_select on docs for select to authenticated using (
  (col <> 'msgs' or position(auth.uid()::text in data->>'k') > 0)
  and (col not in ('posts','comments','games','gscores') or coalesce(data->>'pc','') = '' or public.is_member(data->>'pc'))
);
-- Жазу: тек өз атынан; құпия қауымдастыққа тек мүше жазады; құпия қауымдастыққа тек пароль арқылы (функция) қосылады
create policy docs_insert on docs for insert to authenticated with check (
  uid = auth.uid()
  and (col <> 'msgs' or (data->>'f' = auth.uid()::text and position(auth.uid()::text in data->>'k') > 0))
  and (col not in ('posts','comments','games','gscores') or coalesce(data->>'pc','') = '' or public.is_member(data->>'pc'))
  and (col <> 'members' or not public.is_priv(data->>'c'))
);
create policy docs_update on docs for update to authenticated using (uid = auth.uid()) with check (uid = auth.uid());
-- Өшіру: өзінікін; модератор посттарды/пікірлерді/Shorts-ты; админ кез келгенін (чаттан басқа)
create policy docs_delete on docs for delete to authenticated using (
  uid = auth.uid()
  or (public.is_mod() and col in ('posts','comments','shorts'))
  or (public.is_admin() and col <> 'msgs')
);

drop policy if exists roles_read on roles; drop policy if exists roles_write on roles;
create policy roles_read  on roles for select to authenticated using (true);
create policy roles_write on roles for all    to authenticated using (public.is_admin()) with check (public.is_admin());

-- 5) Data API рұқсаттары
grant usage on schema public to anon, authenticated;
grant select on public.docs to anon;
grant select, insert, update, delete on public.docs to authenticated;
grant select, insert, update, delete on public.roles to authenticated;

-- 6) Нақты уақыт
alter table docs replica identity full;
do $$ begin alter publication supabase_realtime add table docs; exception when duplicate_object then null; end $$;
do $$ begin alter publication supabase_realtime add table roles; exception when duplicate_object then null; end $$;

-- 7) Профиль фотолары (Storage, ≤ 2 МБ, әр қолданушы тек өз папкасына)
insert into storage.buckets(id, name, public, file_size_limit, allowed_mime_types)
values ('avatars','avatars', true, 2097152, array['image/jpeg','image/png','image/webp'])
on conflict (id) do nothing;
drop policy if exists avatars_read on storage.objects; drop policy if exists avatars_up on storage.objects; drop policy if exists avatars_del on storage.objects;
create policy avatars_read on storage.objects for select using (bucket_id = 'avatars');
create policy avatars_up   on storage.objects for insert to authenticated
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
create policy avatars_del  on storage.objects for delete to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);

-- 7b) Қауымдастық суреттері мен пост фотолары (bucket "media"), ≤ 5 МБ
insert into storage.buckets(id, name, public, file_size_limit, allowed_mime_types)
values ('media','media', true, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do nothing;
drop policy if exists media_read on storage.objects; drop policy if exists media_up on storage.objects; drop policy if exists media_del on storage.objects;
create policy media_read on storage.objects for select using (bucket_id = 'media');
create policy media_up   on storage.objects for insert to authenticated
  with check (bucket_id = 'media' and (storage.foldername(name))[1] = auth.uid()::text);
create policy media_del  on storage.objects for delete to authenticated
  using (bucket_id = 'media' and (storage.foldername(name))[1] = auth.uid()::text);

-- 8) Деректер сапасы: бір жазбаның көлемін шектеу (≤ 30 КБ)
do $$ begin
  alter table docs add constraint docs_size check (octet_length(data::text) < 30000);
exception when duplicate_object then null; end $$;

-- 9) Диагностика: сайттағы Баптаулар → "Database check" осыны шақырады
create or replace function public.health() returns jsonb language sql security definer stable set search_path = public as $$
  select jsonb_build_object(
    'docs',         to_regclass('public.docs') is not null,
    'roles',        to_regclass('public.roles') is not null,
    'comm_secrets', to_regclass('public.comm_secrets') is not null,
    'make_private', to_regproc('public.make_private') is not null,
    'join_private', to_regproc('public.join_private') is not null,
    'avatars_bucket', exists(select 1 from storage.buckets where id = 'avatars'),
    'media_bucket',   exists(select 1 from storage.buckets where id = 'media'),
    'version',      6)
$$;
grant execute on function public.health() to anon, authenticated;

notify pgrst, 'reload schema';
