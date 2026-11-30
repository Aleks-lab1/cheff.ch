// cheff.ch : service du tableau de bord privé (cheff.ch/dashboard/), une seule personne.
// - Mot de passe vérifié ici (PBKDF2-SHA256) ; l'appareil reçoit un jeton signé (HMAC) valable 1 an.
// - 5 mots de passe faux de suite : 15 minutes de pause. Changer le mot de passe déconnecte tous les appareils.
// - Les sites et les serveurs sont vérifiés d'ici (Supabase, Zurich) ; les chiffres de Mes Frais viennent de dashboard_stats(),
//   les visiteurs des apps de dashboard_visits().
import { createClient } from 'npm:@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL')!;
function secretKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS') || '{}');
    if (keys && keys['default']) return keys['default'];
  } catch (_e) {
    /* clé historique ci-dessous */
  }
  return Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
}
const db = createClient(SUPABASE_URL, secretKey(), { auth: { persistSession: false, autoRefreshToken: false } });

const PBKDF2_ITER = 150000;
const TOKEN_DAYS = 365;
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;

// Ce qui est vérifié à chaque actualisation.
const SITES: Record<string, string> = {
  ambiance: 'https://ambiance.cheff.ch/',
  factures: 'https://factures.cheff.ch/',
  frais: 'https://mes-frais.cheff.ch/',
  cheff: 'https://cheff.ch/',
};
// Ambiance : mise en relation des téléphones (PeerJS) puis relais de secours (MQTT), comme dans ambiance/js/config.js.
const PEERJS = 'https://0.peerjs.com/';
const RELAYS = [
  { name: 'shiftr.io', url: 'wss://public.cloud.shiftr.io' },
  { name: 'EMQX', url: 'wss://broker.emqx.io:8084/mqtt' },
  { name: 'HiveMQ', url: 'wss://broker.hivemq.com:8884/mqtt' },
  { name: 'Mosquitto', url: 'wss://test.mosquitto.org:8081/mqtt' },
];

const ORIGIN_OK = /^(https:\/\/(www\.)?cheff\.ch|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?)$/;
function cors(req: Request): Record<string, string> {
  const o = req.headers.get('origin') || '';
  return {
    'Access-Control-Allow-Origin': ORIGIN_OK.test(o) ? o : 'https://cheff.ch',
    'Vary': 'Origin',
    'Access-Control-Allow-Headers': 'content-type, x-dashboard-token, apikey, authorization, x-client-info',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Max-Age': '86400',
  };
}

class HttpError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

const enc = new TextEncoder();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function b64u(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(s: string): Uint8Array {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '==='.slice((t.length + 3) % 4)), (c) => c.charCodeAt(0));
}
function same(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/* ---- mot de passe : pbkdf2$<itérations>$<sel>$<empreinte> (base64url) ---- */
async function pbkdf2(pw: string, salt: Uint8Array, iter: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
async function hashPassword(pw: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${b64u(salt)}$${b64u(await pbkdf2(pw, salt, PBKDF2_ITER))}`;
}
async function checkPassword(pw: string, stored: string): Promise<boolean> {
  const p = String(stored || '').split('$');
  if (p.length !== 4 || p[0] !== 'pbkdf2') return false;
  return same(b64u(await pbkdf2(pw, unb64u(p[2]), parseInt(p[1], 10))), p[3]);
}

/* ---- jeton de l'appareil : <données>.<signature> ---- */
async function sign(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', unb64u(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data))));
}
async function makeToken(secret: string): Promise<string> {
  const payload = b64u(enc.encode(JSON.stringify({ iat: Date.now() })));
  return payload + '.' + (await sign(secret, payload));
}
async function tokenOk(secret: string, token: string): Promise<boolean> {
  const [payload, sig] = String(token || '').split('.');
  if (!payload || !sig || !same(sig, await sign(secret, payload))) return false;
  try {
    const { iat } = JSON.parse(new TextDecoder().decode(unb64u(payload)));
    return typeof iat === 'number' && Date.now() - iat < TOKEN_DAYS * 86400000;
  } catch (_e) {
    return false;
  }
}

type Auth = { pass_hash: string; secret: string; fails: number; lock_until: string | null };
async function loadAuth(): Promise<Auth> {
  const { data, error } = await db.from('dashboard_auth').select('pass_hash, secret, fails, lock_until').eq('id', 1).maybeSingle();
  if (error) throw new HttpError(500, 'db', 'Base de données injoignable');
  if (!data) throw new HttpError(503, 'setup', "Le tableau de bord n'a pas encore de mot de passe");
  return data as Auth;
}
async function setAuth(fields: Partial<Auth>) {
  const { error } = await db.from('dashboard_auth').update({ ...fields, updated_at: new Date().toISOString() }).eq('id', 1);
  if (error) throw new HttpError(500, 'db', 'Base de données injoignable');
}
async function authed(req: Request): Promise<Auth> {
  const a = await loadAuth();
  if (!(await tokenOk(a.secret, req.headers.get('x-dashboard-token') || ''))) throw new HttpError(401, 'auth', 'Mot de passe demandé');
  return a;
}

/* ---- vérifications ---- */
type Probe = { ok: boolean; status: number; ms: number; error?: string; json?: Record<string, unknown> };

async function probe(url: string, init: RequestInit = {}, timeout = 8000): Promise<Probe> {
  const t0 = performance.now();
  try {
    const res = await fetch(url, { redirect: 'follow', ...init, signal: AbortSignal.timeout(timeout) });
    const ms = Math.round(performance.now() - t0);
    const text = await res.text().catch(() => '');
    let json: Record<string, unknown> | undefined;
    if ((res.headers.get('content-type') || '').includes('json')) {
      try {
        json = JSON.parse(text);
      } catch (_e) {
        /* pas du JSON */
      }
    }
    return { ok: res.ok, status: res.status, ms, json };
  } catch (e) {
    const ms = Math.round(performance.now() - t0);
    return { ok: false, status: 0, ms, error: (e as Error)?.name === 'TimeoutError' ? 'timeout' : 'network' };
  }
}

// Un relais répond s'il accepte d'ouvrir une connexion WebSocket « mqtt ».
function wsProbe(url: string, timeout = 6000): Promise<{ ok: boolean; ms: number; error?: string }> {
  return new Promise((resolve) => {
    const t0 = performance.now();
    let ws: WebSocket | null = null;
    let done = false;
    const finish = (ok: boolean, error?: string) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws?.close();
      } catch (_e) {
        /* déjà fermé */
      }
      resolve({ ok, ms: Math.round(performance.now() - t0), ...(error ? { error } : {}) });
    };
    const timer = setTimeout(() => finish(false, 'timeout'), timeout);
    try {
      ws = new WebSocket(url, 'mqtt');
      ws.onopen = () => finish(true);
      ws.onerror = () => finish(false, 'network');
      ws.onclose = () => finish(false, 'closed');
    } catch (_e) {
      finish(false, 'unsupported');
    }
  });
}

const slim = (p: Probe) => ({ ok: p.ok, status: p.status, ms: p.ms, ...(p.error ? { error: p.error } : {}) });

async function stats() {
  const t0 = performance.now();
  const statsP = db.rpc('dashboard_stats').then((r) => ({ r, ms: Math.round(performance.now() - t0) }));
  const [visits, sites, peer, relays, facturesApi, fraisApi, frais] = await Promise.all([
    db.rpc('dashboard_visits'),
    Promise.all(Object.entries(SITES).map(async ([id, url]) => [id, slim(await probe(url))] as const)),
    probe(PEERJS),
    Promise.all(RELAYS.map(async (r) => ({ name: r.name, ...(await wsProbe(r.url)) }))),
    probe('https://factures.cheff.ch/api/status', { headers: { accept: 'application/json' } }),
    // Mes Frais : sans jeton, le serveur répond par sa propre erreur ({ code: 'auth' }) : il est debout.
    probe(`${SUPABASE_URL}/functions/v1/api`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"action":"ping"}' }),
    statsP,
  ]);
  const site = Object.fromEntries(sites);
  return {
    at: new Date().toISOString(),
    // Visiteurs de chaque app : en ce moment, aujourd'hui, 7 et 30 jours, et par jour (compteur anonyme, voir dashboard.sql).
    visits: visits.error ? null : visits.data,
    apps: {
      ambiance: { site: site.ambiance, peer: slim(peer), relays },
      factures: {
        site: site.factures,
        api: { ...slim(facturesApi), ok: facturesApi.ok && facturesApi.json?.ok === true, configured: facturesApi.json?.configured === true },
      },
      frais: {
        site: site.frais,
        // Réponse d'erreur du serveur lui-même (code texte) = debout ; la passerelle Supabase répond avec un code numérique.
        api: { ...slim(fraisApi), ok: fraisApi.ok || (fraisApi.status > 0 && fraisApi.status < 500 && typeof fraisApi.json?.code === 'string') },
        db: { ok: !frais.r.error, ms: frais.ms },
        stats: frais.r.error ? null : frais.r.data,
      },
      cheff: { site: site.cheff },
    },
  };
}

/* ---- actions ---- */
async function handle(action: string, body: Record<string, unknown>, req: Request) {
  switch (action) {
    case 'login': {
      const a = await loadAuth();
      const now = Date.now();
      const lockedFor = a.lock_until ? Date.parse(a.lock_until) - now : 0;
      if (lockedFor > 0) {
        throw new HttpError(429, 'locked', `Trop d'essais. Réessaie dans ${Math.ceil(lockedFor / 60000)} min.`);
      }
      if (!(await checkPassword(String(body.password ?? ''), a.pass_hash))) {
        const fails = (a.fails || 0) + 1;
        const lock = fails >= MAX_FAILS;
        await setAuth({ fails: lock ? 0 : fails, lock_until: lock ? new Date(now + LOCK_MS).toISOString() : null });
        await sleep(400);
        throw new HttpError(401, 'bad_password', lock ? 'Mot de passe incorrect. Trop d\'essais : réessaie dans 15 min.' : 'Mot de passe incorrect.');
      }
      if (a.fails || a.lock_until) await setAuth({ fails: 0, lock_until: null });
      return { token: await makeToken(a.secret) };
    }
    case 'stats': {
      await authed(req);
      return await stats();
    }
    case 'password': {
      const a = await authed(req);
      if (!(await checkPassword(String(body.current ?? ''), a.pass_hash))) {
        await sleep(400);
        throw new HttpError(401, 'bad_password', 'Mot de passe actuel incorrect.');
      }
      const next = String(body.next ?? '');
      if (next.length < 8) throw new HttpError(400, 'weak', 'Le nouveau mot de passe doit faire au moins 8 caractères.');
      if (next.length > 200) throw new HttpError(400, 'weak', 'Mot de passe trop long.');
      const secret = b64u(crypto.getRandomValues(new Uint8Array(32)));
      await setAuth({ pass_hash: await hashPassword(next), secret, fails: 0, lock_until: null });
      return { token: await makeToken(secret) };
    }
  }
  throw new HttpError(400, 'action', 'Action inconnue');
}

Deno.serve(async (req: Request) => {
  const headers = cors(req);
  if (req.method === 'OPTIONS') return new Response('ok', { headers });
  const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), { status, headers: { ...headers, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  if (req.method !== 'POST') return json({ error: 'POST attendu' }, 405);
  try {
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    return json(await handle(String(body.action || ''), body, req));
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message, code: e.code }, e.status);
    console.error(e);
    return json({ error: 'Erreur du serveur', code: 'server' }, 500);
  }
});
