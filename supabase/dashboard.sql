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

-- Premier mot de passe (à faire une fois, avec l'empreinte calculée hors de la base) :
-- insert into public.dashboard_auth (pass_hash, secret) values ('pbkdf2$150000$<sel>$<empreinte>', '<32 octets base64url>');
