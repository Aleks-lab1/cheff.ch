-- cheff.ch : tableau de bord privé (projet Supabase « mes-frais »).
-- Déjà installé. Ce fichier sert à réinstaller : Supabase → SQL Editor → coller → Run,
-- puis déployer functions/cheff-dashboard/index.ts (nom « cheff-dashboard », vérification JWT désactivée).
-- Accès uniquement par la fonction « cheff-dashboard » (clé secrète) : aucune politique RLS pour anon/authenticated.

-- Une seule ligne : le mot de passe (empreinte PBKDF2), la clé qui signe les jetons des appareils,
-- et le compteur d'essais ratés (5 ratés = 15 min de pause).
create table if not exists public.dashboard_auth (
  id smallint primary key default 1 check (id = 1),
  pass_hash text not null,
  secret text not null,
  fails integer not null default 0,
  lock_until timestamptz,
  updated_at timestamptz not null default now()
);
alter table public.dashboard_auth enable row level security;
revoke all on public.dashboard_auth from anon, authenticated;

-- Tous les chiffres de Mes Frais en une seule requête (heure de Zurich).
create or replace function public.dashboard_stats()
returns jsonb
language sql
stable
set search_path = public, pg_temp
as $$
with
  b as (
    select (now() at time zone 'Europe/Zurich')::date as today,
           date_trunc('month', now() at time zone 'Europe/Zurich')::date as month_start
  ),
  r as (select * from public.receipts where not deleted),
  people as (
    select m.id, m.team_id, coalesce(a.name, m.name) as name, m.last_seen
    from public.members m
    left join public.accounts a on a.id = m.account_id
    where not m.revoked
  )
select jsonb_build_object(
  'teams', (select count(*) from public.teams),
  'devices', (select count(*) from people),
  'accounts', (select count(*) from public.accounts where not revoked),
  'online_now', (select coalesce(jsonb_agg(distinct name), '[]'::jsonb) from people where last_seen > now() - interval '5 minutes'),
  'active_today', (select count(*) from people, b where (last_seen at time zone 'Europe/Zurich')::date = b.today),
  'active_7d', (select count(*) from people where last_seen > now() - interval '7 days'),
  'last_seen', (select max(last_seen) from people),
  'receipts', (select count(*) from r),
  'receipts_today', (select count(*) from r, b where (r.created_at at time zone 'Europe/Zurich')::date = b.today),
  'receipts_7d', (select count(*) from r where r.created_at > now() - interval '7 days'),
  'spend_month', (
    select coalesce(jsonb_agg(jsonb_build_object('currency', cur, 'total', tot) order by tot desc), '[]'::jsonb)
    from (select coalesce(nullif(r.currency, ''), 'CHF') as cur, sum(r.amount) as tot
          from r, b where r.date >= b.month_start and r.date <= b.today and r.amount is not null
          group by 1) s
  ),
  'daily', (
    select jsonb_agg(jsonb_build_object('day', d.day, 'n', coalesce(c.n, 0)) order by d.day)
    from (select (b.today - g)::date as day from b, generate_series(0, 13) g) d
    left join (select (created_at at time zone 'Europe/Zurich')::date as day, count(*) as n from r group by 1) c on c.day = d.day
  ),
  'recent', (
    select coalesce(jsonb_agg(x order by x.at desc), '[]'::jsonb)
    from (select r.created_at as at, r.added_by_name as who, r.merchant, r.amount, r.currency, t.name as team
          from r join public.teams t on t.id = r.team_id
          order by r.created_at desc limit 6) x
  ),
  'team_list', (
    select coalesce(jsonb_agg(x order by x.receipts desc), '[]'::jsonb)
    from (select t.name,
                 (select count(*) from people p where p.team_id = t.id) as devices,
                 (select count(*) from r where r.team_id = t.id) as receipts,
                 greatest((select max(updated_at) from public.receipts where team_id = t.id),
                          (select max(last_seen) from people p where p.team_id = t.id)) as last_activity
          from public.teams t) x
  ),
  'files', (select count(*) from storage.objects where bucket_id = 'tickets'),
  'storage_bytes', (select coalesce(sum((metadata->>'size')::bigint), 0) from storage.objects where bucket_id = 'tickets'),
  'db_bytes', pg_database_size(current_database())
);
$$;

revoke all on function public.dashboard_stats() from public, anon, authenticated;
grant execute on function public.dashboard_stats() to service_role;

-- ---------------------------------------------------------------------------------------------
-- Compteur de visiteurs des apps (anonyme). Chaque app envoie « je suis là » toutes les 30 s tant
-- qu'elle est à l'écran, et « je pars » quand on la quitte. Le visiteur est un numéro tiré au hasard
-- sur l'appareil et renouvelé chaque jour : ni adresse IP, ni appareil, ni suivi d'un jour à l'autre.
create table if not exists public.app_visits (
  app text not null check (app in ('ambiance', 'factures', 'frais', 'cheff')),
  day date not null,
  visitor uuid not null,
  first_at timestamptz not null default now(),
  last_at timestamptz not null default now(),
  live_until timestamptz not null default now(),
  beats integer not null default 1,
  primary key (app, day, visitor)
);
create index if not exists app_visits_live_idx on public.app_visits (live_until);
create index if not exists app_visits_day_idx on public.app_visits (day);
alter table public.app_visits enable row level security;
revoke all on public.app_visits from anon, authenticated;

-- Appelée par les apps avec la clé publique (POST /rest/v1/rpc/track_visit).
create or replace function public.track_visit(p_app text, p_visitor uuid, p_leave boolean default false)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_day date := (now() at time zone 'Europe/Zurich')::date;
begin
  if p_visitor is null or p_app is null or p_app not in ('ambiance', 'factures', 'frais', 'cheff') then
    return;
  end if;
  if p_leave then
    update public.app_visits set last_at = now(), live_until = now()
      where app = p_app and visitor = p_visitor and live_until > now();
    return;
  end if;
  update public.app_visits set last_at = now(), live_until = now() + interval '75 seconds', beats = beats + 1
    where app = p_app and day = v_day and visitor = p_visitor;
  if found then
    return;
  end if;
  -- Garde-fou : au plus 20 000 visiteurs par app et par jour (protège la base d'envois abusifs).
  if (select count(*) from public.app_visits where app = p_app and day = v_day) >= 20000 then
    return;
  end if;
  insert into public.app_visits (app, day, visitor, live_until)
    values (p_app, v_day, p_visitor, now() + interval '75 seconds')
    on conflict (app, day, visitor) do update
      set last_at = now(), live_until = excluded.live_until, beats = public.app_visits.beats + 1;
end;
$$;
revoke all on function public.track_visit(text, uuid, boolean) from public;
grant execute on function public.track_visit(text, uuid, boolean) to anon, authenticated;

-- Chiffres des visites pour le tableau de bord (heure de Zurich).
create or replace function public.dashboard_visits()
returns jsonb
language sql
stable
set search_path = public, pg_temp
as $$
with
  b as (select (now() at time zone 'Europe/Zurich')::date as today),
  a(app) as (values ('ambiance'), ('factures'), ('frais'), ('cheff')),
  d as (select (b.today - g)::date as day from b, generate_series(0, 13) g)
select jsonb_build_object(
  'since', (select min(first_at) from public.app_visits),
  'apps', (
    select jsonb_object_agg(a.app, jsonb_build_object(
      'live', (select count(distinct v.visitor) from public.app_visits v where v.app = a.app and v.live_until > now()),
      'today', (select count(*) from public.app_visits v, b where v.app = a.app and v.day = b.today),
      'week', (select count(*) from public.app_visits v, b where v.app = a.app and v.day > b.today - 7),
      'month', (select count(*) from public.app_visits v, b where v.app = a.app and v.day > b.today - 30)
    ))
    from a
  ),
  'daily', (
    select jsonb_agg(jsonb_build_object('day', d.day, 'n', (select count(*) from public.app_visits v where v.day = d.day)) order by d.day)
    from d
  )
);
$$;
revoke all on function public.dashboard_visits() from public, anon, authenticated;
grant execute on function public.dashboard_visits() to service_role;

-- Premier mot de passe (à faire une fois, avec l'empreinte calculée hors de la base) :
-- insert into public.dashboard_auth (pass_hash, secret) values ('pbkdf2$150000$<sel>$<empreinte>', '<32 octets base64url>');
