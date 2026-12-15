-- Drunologia: таблица игроков, права доступа и админка. Вход только через Steam.
-- Повторный запуск безопасен.

create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  nick text not null,
  steam_id text unique,
  avatar text,
  is_admin boolean not null default false,
  banned boolean not null default false,
  state jsonb not null default '{}'::jsonb,
  admin_rev int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.profiles add column if not exists steam_id text unique;
alter table public.profiles add column if not exists avatar text;
alter table public.profiles drop constraint if exists profiles_nick_key;
alter table public.profiles enable row level security;

create or replace function public.is_admin() returns boolean
language sql security definer set search_path = public stable as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid()), false)
$$;

drop policy if exists "read own or admin" on public.profiles;
create policy "read own or admin" on public.profiles for select
  using (id = auth.uid() or public.is_admin());
drop policy if exists "update own or admin" on public.profiles;
create policy "update own or admin" on public.profiles for update
  using (id = auth.uid() or public.is_admin())
  with check (id = auth.uid() or public.is_admin());

-- Игрок не может сам выдать себе админку, снять бан или сменить ник/Steam.
create or replace function public.protect_profile() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(auth.role(), '') <> 'service_role' and not public.is_admin() then
    if old.banned then raise exception 'banned'; end if;
    new.is_admin := old.is_admin; new.banned := old.banned; new.admin_rev := old.admin_rev;
    new.nick := old.nick; new.steam_id := old.steam_id; new.avatar := old.avatar;
  end if;
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists protect_profile on public.profiles;
create trigger protect_profile before update on public.profiles
  for each row execute function public.protect_profile();

-- Профиль создаётся при первом входе через Steam. Первый вошедший — админ.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, nick, steam_id, avatar, is_admin)
  values (new.id, coalesce(new.raw_user_meta_data->>'nick', 'player'),
          new.raw_user_meta_data->>'steam_id', new.raw_user_meta_data->>'avatar',
          not exists (select 1 from public.profiles where is_admin));
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Новые проекты Supabase не выдают права на таблицы автоматически.
grant usage on schema public to authenticated;
grant select, update on public.profiles to authenticated;
grant execute on function public.is_admin() to authenticated;
