const express = require('express');
const crypto = require('crypto');
const { Redis } = require('@upstash/redis');

const E = process.env;
const { OSU_CLIENT_ID, OSU_CLIENT_SECRET, ADMIN_PASSWORD } = E;
const MODES = ['osu', 'taiko', 'fruits', 'mania'];

// Vercel's Redis integration injects KV_REST_API_URL / KV_REST_API_TOKEN
const redis = new Redis({
  url: E.UPSTASH_REDIS_REST_URL || E.KV_REST_API_URL,
  token: E.UPSTASH_REDIS_REST_TOKEN || E.KV_REST_API_TOKEN,
});
const load = async () => (await redis.get('players')) || []; // default: empty list
const save = (list) => redis.set('players', list);

// ---- osu! API v2 ----
let token = null, tokenExp = 0;
async function getToken() {
  if (token && Date.now() < tokenExp) return token;
  const r = await fetch('https://osu.ppy.sh/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ client_id: Number(OSU_CLIENT_ID), client_secret: OSU_CLIENT_SECRET, grant_type: 'client_credentials', scope: 'public' }),
  });
  if (!r.ok) throw new Error('osu! auth failed - check your client ID and secret');
  const j = await r.json();
  token = j.access_token;
  tokenExp = Date.now() + (j.expires_in - 60) * 1000;
  return token;
}
async function osuUser(who, mode, key) {
  const r = await fetch(`https://osu.ppy.sh/api/v2/users/${encodeURIComponent(who)}/${mode}?key=${key}`, {
    headers: { Authorization: `Bearer ${await getToken()}`, Accept: 'application/json' },
  });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`osu! API error ${r.status}`);
  return r.json();
}

// ---- 5 minute stats cache (per warm instance) ----
const cache = new Map();
async function stats(id, mode) {
  const k = `${id}:${mode}`, hit = cache.get(k);
  if (hit && Date.now() - hit.at < 5 * 60e3) return hit.data;
  const u = await osuUser(id, mode, 'id');
  if (!u) return null;
  const data = {
    id: u.id, username: u.username, avatar: u.avatar_url, country: u.country_code,
    globalRank: u.statistics?.global_rank ?? null,
    countryRank: u.statistics?.country_rank ?? null,
    pp: Math.round(u.statistics?.pp ?? 0),
  };
  cache.set(k, { at: Date.now(), data });
  return data;
}

// ---- admin auth: stateless signed cookie (works across serverless instances) ----
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
const sign = (v) => crypto.createHmac('sha256', `${ADMIN_PASSWORD}|${OSU_CLIENT_SECRET}`).update(v).digest('hex');
const getSid = (req) => /(?:^|; )sid=(\d+\.[a-f0-9]+)/.exec(req.headers.cookie || '')?.[1];
function validSid(sid) {
  if (!sid) return false;
  const [exp, sig] = sid.split('.');
  if (Number(exp) < Date.now()) return false;
  const good = sign(exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}
const requireAdmin = (req, res, next) => (validSid(getSid(req)) ? next() : res.status(401).json({ error: 'Admin login required' }));
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch((e) => res.status(502).json({ error: e.message }));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2kb' }));
app.use((req, res, next) => (OSU_CLIENT_ID && OSU_CLIENT_SECRET && ADMIN_PASSWORD ? next()
  : res.status(500).json({ error: 'Server not configured: set OSU_CLIENT_ID, OSU_CLIENT_SECRET and ADMIN_PASSWORD' })));

app.get('/api/leaderboard', wrap(async (req, res) => {
  const mode = MODES.includes(req.query.mode) ? req.query.mode : 'osu';
  const rows = (await Promise.all((await load()).map((p) => stats(p.id, mode).catch(() => null)))).filter(Boolean);
  rows.sort((a, b) => (a.globalRank ?? Infinity) - (b.globalRank ?? Infinity));
  res.json({ mode, players: rows });
}));

app.get('/api/admin/me', (req, res) => res.json({ admin: validSid(getSid(req)) }));

app.post('/api/admin/login', wrap(async (req, res) => {
  const key = 'fails:' + req.ip;
  if ((Number(await redis.get(key)) || 0) >= 5) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  if (crypto.timingSafeEqual(sha(req.body?.password ?? ''), sha(ADMIN_PASSWORD))) {
    await redis.del(key);
    const exp = String(Date.now() + 7 * 864e5);
    res.setHeader('Set-Cookie', `sid=${exp}.${sign(exp)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800; Secure`);
    return res.json({ admin: true });
  }
  await redis.incr(key);
  await redis.expire(key, 900);
  res.status(401).json({ error: 'Wrong password' });
}));

app.post('/api/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0');
  res.json({ admin: false });
});

app.post('/api/admin/players', requireAdmin, wrap(async (req, res) => {
  const name = String(req.body?.username ?? '').trim();
  if (!name) return res.status(400).json({ error: 'Enter a username' });
  const u = await osuUser(name, 'osu', 'username');
  if (!u) return res.status(404).json({ error: `No osu! player named "${name}"` });
  const list = await load();
  if (list.some((p) => p.id === u.id)) return res.status(409).json({ error: `${u.username} is already on the list` });
  list.push({ id: u.id, username: u.username });
  await save(list);
  res.json({ added: u.username });
}));

app.delete('/api/admin/players/:id', requireAdmin, wrap(async (req, res) => {
  await save((await load()).filter((p) => String(p.id) !== req.params.id));
  res.json({ ok: true });
}));

const fs = require('fs');
const path = require('path');
app.get('/', (req, res) => {
  res.type('html').send(fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8'));
});

module.exports = app;
