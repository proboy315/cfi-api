import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pino from 'pino';
import {
  makeWASocket,
  useMultiFileAuthState,
  makeCacheableSignalKeyStore,
  Browsers,
  jidNormalizedUser,
  fetchLatestBaileysVersion
} from '@whiskeysockets/baileys';

// One Heroku web dyno: pairing state and one-time keys live only in memory.
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '256kb' }));

const log = pino({ level: process.env.LOG_LEVEL || 'info' });
const quietLog = pino({ level: 'fatal' });
const PORT = Number(process.env.PORT || 3000);
const CHANNELS_URL = process.env.CHANNELS_URL || 'https://proboy.vercel.app/bot/ids.json';
const SESSION_ROOT = path.join(os.tmpdir(), 'proboy-public-login');
const LOGIN_SECRET = process.env.LOGIN_SECRET;
const PAIR_LIFETIME_MS = 2 * 60 * 1000;
const KEY_LIFETIME_MS = 60 * 60 * 1000;
const SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
const CATALOG_LIFETIME_MS = 10 * 60 * 1000;
const MAX_ACTIVE_PAIRINGS = 20;
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const terminalPhases = new Set(['ready', 'used', 'error', 'cancelled']);
const pairings = new Map();
const busyNumbers = new Map();
const limits = new Map();
let shuttingDown = false;
let cachedWaVersion;
let versionCheckedAt = 0;

if (!LOGIN_SECRET || LOGIN_SECRET.length < 32) {
  throw new Error('LOGIN_SECRET must be at least 32 characters');
}

const configuredOrigins = new Set(
  String(process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map(value => normalizeOrigin(value.trim()))
    .filter(Boolean)
);
const allowAnyOrigin = String(process.env.ALLOWED_ORIGINS || '').split(',').some(value => value.trim() === '*');

function normalizeOrigin(value) {
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function requestOrigin(req) {
  return normalizeOrigin(`${req.protocol}://${req.get('host') || 'localhost'}`) || 'http://localhost';
}

function isAllowedOrigin(origin, req) {
  return Boolean(origin && (allowAnyOrigin || configuredOrigins.has(origin) || origin === requestOrigin(req)));
}

function maskedNumber(number) {
  return `${number.slice(0, 3)}***${number.slice(-2)}`;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
      })
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function randomKey(length) {
  let value = '';
  for (let i = 0; i < length; i++) value += ALPHABET[crypto.randomInt(ALPHABET.length)];
  return value;
}

function signature(value) {
  return crypto.createHmac('sha256', LOGIN_SECRET).update(value).digest('base64url');
}

function signPayload(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${signature(body)}`;
}

function readPayload(token, expectedType) {
  if (typeof token !== 'string' || token.length > 150000) return null;
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const supplied = Buffer.from(parts[1], 'base64url');
  const expected = Buffer.from(signature(parts[0]), 'base64url');
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    if (payload?.type !== expectedType || !Number.isSafeInteger(payload.exp) || payload.exp <= Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function keyDigest(pairId, key) {
  return crypto.createHmac('sha256', LOGIN_SECRET).update(`one-time-key:${pairId}:${key}`).digest();
}

function parsePhone(value) {
  if (typeof value !== 'string' || !/^\+?[0-9\s()-]{7,25}$/.test(value)) return null;
  const digits = value.replace(/\D/g, '');
  return /^\d{7,15}$/.test(digits) ? digits : null;
}

function parseChannel(value) {
  if (typeof value !== 'string') return null;
  const raw = value.trim();
  if (/^\d{8,24}@newsletter$/i.test(raw)) return raw.toLowerCase();
  if (/^[A-Za-z0-9]{15,80}$/.test(raw)) return raw;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' || !['whatsapp.com', 'www.whatsapp.com'].includes(url.hostname)) return null;
    const match = /^\/channel\/([A-Za-z0-9]{15,80})\/?$/.exec(url.pathname);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

function cleanChannels(values) {
  if (!Array.isArray(values)) return null;
  const output = [];
  const seen = new Set();
  for (const value of values) {
    const id = parseChannel(value);
    if (!id) return null;
    if (!seen.has(id)) {
      seen.add(id);
      output.push(id);
    }
  }
  return output;
}

async function fetchRemoteChannels() {
  const response = await fetch(CHANNELS_URL, {
    cache: 'no-store',
    headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
    signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error(`Channel source returned HTTP ${response.status}`);
  const claimedSize = Number(response.headers.get('content-length') || 0);
  if (claimedSize > 256000) throw new Error('Channel source is too large');
  const raw = await response.text();
  if (Buffer.byteLength(raw) > 256000) throw new Error('Channel source is too large');
  const parsed = JSON.parse(raw);
  const rows = Array.isArray(parsed) ? parsed : parsed?.newsletters;
  if (!Array.isArray(rows)) throw new Error('Channel source must contain a newsletter array');
  const channels = [];
  const seen = new Set();
  for (const row of rows) {
    const id = parseChannel(typeof row === 'string' ? row : row?.id || row?.url);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const suppliedName = typeof row?.name === 'string' ? row.name.trim() : '';
    channels.push({ id, name: suppliedName.slice(0, 80) || `Channel ${channels.length + 1}` });
  }
  return channels;
}

function takeRate(key, max, windowMs) {
  const now = Date.now();
  const current = limits.get(key);
  if (!current || current.resetAt <= now) {
    limits.set(key, { count: 1, resetAt: now + windowMs });
    return { ok: true, retryAfter: 0 };
  }
  if (current.count >= max) return { ok: false, retryAfter: Math.ceil((current.resetAt - now) / 1000) };
  current.count++;
  return { ok: true, retryAfter: 0 };
}

function rateError(res, result) {
  res.set('Retry-After', String(result.retryAfter));
  return res.status(429).json({ success: false, error: 'Too many requests. Please try again later.' });
}

function statusView(state) {
  return {
    success: true,
    phase: state.phase,
    code: state.phase === 'waiting_pair' ? state.code : null,
    codeExpiresAt: state.codeExpiresAt || null,
    followed: state.followed,
    failed: state.followFailed,
    total: state.followChannels.length,
    error: state.error || null,
    logout: state.logoutResult || null
  };
}

async function currentWaVersion() {
  if (Date.now() - versionCheckedAt < 6 * 60 * 60 * 1000) return cachedWaVersion;
  versionCheckedAt = Date.now();
  try {
    const result = await withTimeout(fetchLatestBaileysVersion(), 8000, 'WhatsApp version lookup');
    cachedWaVersion = result.version;
  } catch (error) {
    log.warn({ error: error.message }, 'Using the bundled WhatsApp protocol version');
  }
  return cachedWaVersion;
}

async function requestDeviceLogout(sock, state) {
  const jid = sock?.authState?.creds?.me?.id;
  if (!jid) throw new Error('Linked device ID is unavailable');
  try {
    await withTimeout(sock.query({
      tag: 'iq',
      attrs: { to: 's.whatsapp.net', type: 'set', xmlns: 'md' },
      content: [{ tag: 'remove-companion-device', attrs: { jid, reason: 'user_initiated' } }]
    }), 12000, 'Logout confirmation');
    return 'acknowledged';
  } catch (error) {
    if (state.closeStatus === 401) return 'acknowledged';
    log.warn({ error: error.message }, 'Logout confirmation failed; trying Baileys logout');
    await withTimeout(sock.logout(), 8000, 'Logout request');
    return 'requested';
  }
}

async function cleanupPairing(state, logout) {
  if (state.cleanupPromise) return state.cleanupPromise;
  state.cleanupPromise = (async () => {
    state.finalizing = true;
    clearTimeout(state.pairTimer);
    let result = logout ? 'failed' : 'not_connected';
    if (logout && state.sock) {
      try {
        result = await requestDeviceLogout(state.sock, state);
      } catch (error) {
        result = 'failed';
        log.error({ pairId: state.id, error: error.message }, 'Could not request linked device logout');
      }
    }
    try { state.sock?.end?.(undefined); } catch {}
    state.cleaned = true;
    let writesFinished = true;
    try {
      await withTimeout(state.saveChain, 5000, 'Credential write');
    } catch (error) {
      writesFinished = false;
      log.error({ pairId: state.id, error: error.message }, 'Temporary credential writes did not finish');
      state.saveChain.finally(() => fs.rm(state.dir, { recursive: true, force: true })).catch(() => {});
    }
    if (state.dir) {
      try { await fs.rm(state.dir, { recursive: true, force: true }); }
      catch (error) {
        result = 'failed';
        log.error({ pairId: state.id, error: error.message }, 'Could not remove temporary credentials');
      }
    }
    if (!writesFinished) result = 'failed';
    state.sock = null;
    if (busyNumbers.get(state.number) === state.id) busyNumbers.delete(state.number);
    state.logoutResult = result;
    return result;
  })();
  return state.cleanupPromise;
}

async function failPairing(state, message) {
  if (terminalPhases.has(state.phase)) return;
  state.phase = 'error';
  state.error = message;
  state.keyHash = null;
  state.retainUntil = Date.now() + 5 * 60 * 1000;
  await cleanupPairing(state, state.connected);
  if (state.logoutResult === 'failed') {
    state.error += ' Check Linked Devices in WhatsApp and remove this device manually.';
  }
}

async function resolveAndFollow(sock, channelId) {
  let jid = channelId;
  if (!jid.endsWith('@newsletter')) {
    const metadata = await withTimeout(sock.newsletterMetadata('invite', channelId), 8000, 'Channel lookup');
    jid = metadata?.id;
    if (!jid || !/^\d{8,24}@newsletter$/.test(jid)) throw new Error('Channel invite could not be resolved');
  }
  await withTimeout(sock.newsletterFollow(jid), 10000, 'Channel follow');
}

async function processConnected(state) {
  if (state.processing || state.finalizing || terminalPhases.has(state.phase)) return;
  state.processing = true;
  state.connected = true;
  clearTimeout(state.pairTimer);
  const sock = state.sock;
  try {
    const selfJid = jidNormalizedUser(sock.user?.id || '');
    if (selfJid !== `${state.number}@s.whatsapp.net`) {
      throw new Error('The linked WhatsApp account does not match the entered number');
    }
    state.code = null;
    state.phase = 'following';
    for (const channelId of state.followChannels) {
      if (state.cancelRequested) throw new Error('Pairing cancelled');
      try {
        await resolveAndFollow(sock, channelId);
        state.followed++;
      } catch (error) {
        const status = error?.output?.statusCode;
        if (status === 409 || /already (follow|subscri)/i.test(error?.message || '')) {
          state.followed++;
        } else {
          state.followFailed++;
          log.warn({ pairId: state.id, channelId, error: error.message }, 'Channel follow failed');
        }
      }
    }
    if (state.cancelRequested) throw new Error('Pairing cancelled');
    state.phase = 'sending_key';
    const key = randomKey(10);
    await withTimeout(sock.sendMessage(selfJid, { text: key }), 15000, 'Login key message');
    if (state.cancelRequested) throw new Error('Pairing cancelled');
    state.keyHash = keyDigest(state.id, key);
    state.keyExpiresAt = Date.now() + KEY_LIFETIME_MS;
    state.phase = 'logging_out';
    await sleep(1200);
    const logoutResult = await cleanupPairing(state, true);
    if (state.cancelRequested) throw new Error('Pairing cancelled');
    if (logoutResult !== 'acknowledged' && logoutResult !== 'requested') {
      throw new Error('Automatic device logout could not be completed');
    }
    state.phase = 'ready';
    state.retainUntil = state.keyExpiresAt;
    log.info({ pairId: state.id, followed: state.followed, failed: state.followFailed, logoutResult }, 'Pairing completed');
  } catch (error) {
    log.error({ pairId: state.id, error: error.message }, 'Pairing failed');
    await failPairing(state, error.message === 'Pairing cancelled' ? error.message : 'Login could not be completed.');
  }
}

async function runPairing(state) {
  try {
    state.dir = path.join(SESSION_ROOT, state.id);
    await fs.mkdir(state.dir, { recursive: true, mode: 0o700 });
    const { state: authState, saveCreds } = await useMultiFileAuthState(state.dir);
    if (state.cancelRequested || terminalPhases.has(state.phase)) {
      await fs.rm(state.dir, { recursive: true, force: true });
      return;
    }
    const version = await currentWaVersion();
    if (state.cancelRequested || terminalPhases.has(state.phase)) {
      await fs.rm(state.dir, { recursive: true, force: true });
      return;
    }
    const sock = makeWASocket({
      ...(version ? { version } : {}),
      auth: {
        creds: authState.creds,
        keys: makeCacheableSignalKeyStore(authState.keys, quietLog)
      },
      logger: quietLog,
      browser: Browsers.windows('Chrome'),
      printQRInTerminal: false,
      markOnlineOnConnect: false,
      syncFullHistory: false,
      connectTimeoutMs: 30000,
      defaultQueryTimeoutMs: 15000,
      keepAliveIntervalMs: 30000
    });
    state.sock = sock;
    sock.ev.on('creds.update', () => {
      if (state.cleaned) return;
      state.saveChain = state.saveChain.then(saveCreds).catch(error => {
        log.error({ pairId: state.id, error: error.message }, 'Temporary credential write failed');
      });
    });
    sock.ev.on('connection.update', update => {
      if (update.connection === 'open') {
        processConnected(state).catch(error => {
          log.error({ pairId: state.id, error: error.message }, 'Connection handler failed');
        });
      } else if (update.connection === 'close') {
        state.closeStatus = update.lastDisconnect?.error?.output?.statusCode || null;
        if (!state.finalizing && !state.processing && !terminalPhases.has(state.phase)) {
          failPairing(state, 'WhatsApp connection closed. Please request a new pairing code.').catch(error => {
            log.error({ pairId: state.id, error: error.message }, 'Connection cleanup failed');
          });
        }
      }
    });
    if (state.cancelRequested || terminalPhases.has(state.phase)) {
      try { sock.end?.(undefined); } catch {}
      state.cleaned = true;
      await fs.rm(state.dir, { recursive: true, force: true });
      if (busyNumbers.get(state.number) === state.id) busyNumbers.delete(state.number);
      return;
    }
    state.phase = 'getting_code';
    await sleep(1800);
    if (state.cancelRequested || terminalPhases.has(state.phase)) return;
    let code;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        code = await withTimeout(sock.requestPairingCode(state.number), 12000, 'Pairing code');
        break;
      } catch (error) {
        if (attempt === 2 || state.finalizing || terminalPhases.has(state.phase)) throw error;
        await sleep(1500);
      }
    }
    if (state.processing || state.finalizing || terminalPhases.has(state.phase)) return;
    state.code = String(code).replace(/[^A-Za-z0-9]/g, '').match(/.{1,4}/g)?.join('-') || String(code);
    state.codeExpiresAt = Date.now() + 60 * 1000;
    state.phase = 'waiting_pair';
  } catch (error) {
    if (state.processing || state.finalizing) return;
    log.error({ pairId: state.id, error: error.message }, 'Could not start pairing');
    await failPairing(state, 'Could not generate a pairing code. Please try again.');
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of limits) if (entry.resetAt <= now) limits.delete(key);
  for (const [id, state] of pairings) {
    if (state.retainUntil && state.retainUntil <= now) pairings.delete(id);
  }
}, 5 * 60 * 1000).unref();

app.use((req, res, next) => {
  if (!req.path.startsWith('/autologin')) return next();
  if (process.env.NODE_ENV === 'production' && !req.secure) {
    return res.redirect(308, `https://${req.get('host')}${req.originalUrl}`);
  }
  res.set('Cache-Control', 'no-store');
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'no-referrer');
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (req.secure) res.set('Strict-Transport-Security', 'max-age=31536000');
  const origin = normalizeOrigin(req.get('origin') || '');
  if (origin && isAllowedOrigin(origin, req)) {
    res.set('Access-Control-Allow-Origin', allowAnyOrigin ? '*' : origin);
    res.vary('Origin');
  }
  if (req.method === 'OPTIONS') {
    if (origin && !isAllowedOrigin(origin, req)) return res.sendStatus(403);
    res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.set('Access-Control-Allow-Headers', 'Content-Type');
    return res.sendStatus(204);
  }
  if (origin && !isAllowedOrigin(origin, req)) {
    return res.status(403).json({ success: false, error: 'This website is not allowed to use this login service.' });
  }
  next();
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.get('/autologin/api/channels', async (_req, res) => {
  try {
    const channels = await fetchRemoteChannels();
    const catalogToken = signPayload({
      type: 'catalog',
      ids: channels.map(channel => channel.id),
      exp: Date.now() + CATALOG_LIFETIME_MS
    });
    return res.json({ success: true, channels, catalogToken, source: CHANNELS_URL });
  } catch (error) {
    log.warn({ error: error.message }, 'Remote channel source unavailable');
    return res.status(502).json({ success: false, channels: [], error: 'Channel list is temporarily unavailable.' });
  }
});

app.post('/autologin/api/pair', async (req, res) => {
  if (shuttingDown) return res.status(503).json({ success: false, error: 'Service is restarting. Please try again.' });
  const number = parsePhone(req.body?.number);
  const siteOrigin = normalizeOrigin(req.body?.siteOrigin || '');
  if (!number) return res.status(400).json({ success: false, error: 'Enter a valid international WhatsApp number.' });
  if (!siteOrigin || !isAllowedOrigin(siteOrigin, req)) {
    return res.status(403).json({ success: false, error: 'This website is not allowed to use this login service.' });
  }
  if (req.body?.accountConsent !== true) {
    return res.status(400).json({ success: false, error: 'Confirm that this is your WhatsApp account.' });
  }
  if (busyNumbers.has(number)) return res.status(409).json({ success: false, error: 'A pairing is already in progress for this number.' });
  if (busyNumbers.size >= MAX_ACTIVE_PAIRINGS) {
    return res.status(503).json({ success: false, error: 'The service is busy. Please try again shortly.' });
  }
  const followConsent = req.body?.followConsent === true;
  let followChannels = [];
  if (followConsent) {
    const catalog = readPayload(req.body?.catalogToken, 'catalog');
    const extraChannels = cleanChannels(req.body?.extraChannels);
    if (!catalog || !Array.isArray(catalog.ids) || !extraChannels) {
      return res.status(400).json({ success: false, error: 'Channel list expired. Refresh it and try again.' });
    }
    const remoteChannels = cleanChannels(catalog.ids);
    if (!remoteChannels) return res.status(400).json({ success: false, error: 'Invalid channel list.' });
    followChannels = [...new Set([...remoteChannels, ...extraChannels])];
  }
  const ipRate = takeRate(`pair-ip:${req.ip}`, 5, 5 * 60 * 1000);
  if (!ipRate.ok) return rateError(res, ipRate);
  const phoneRate = takeRate(`pair-phone:${number}`, 3, 15 * 60 * 1000);
  if (!phoneRate.ok) return rateError(res, phoneRate);
  const id = crypto.randomBytes(24).toString('base64url');
  const state = {
    id, number, siteOrigin, followChannels,
    phase: 'starting', code: null, codeExpiresAt: null,
    followed: 0, followFailed: 0, keyHash: null, keyExpiresAt: null,
    logoutResult: null, error: null, sock: null, dir: null,
    connected: false, processing: false, finalizing: false, closeStatus: null,
    cancelRequested: false, cleaned: false, cleanupPromise: null,
    saveChain: Promise.resolve(), retainUntil: null, pairTimer: null
  };
  pairings.set(id, state);
  busyNumbers.set(number, id);
  state.pairTimer = setTimeout(() => {
    if (!state.connected && !terminalPhases.has(state.phase)) {
      failPairing(state, 'Pairing timed out. Please request a new code.').catch(error => {
        log.error({ pairId: id, error: error.message }, 'Timeout cleanup failed');
      });
    }
  }, PAIR_LIFETIME_MS);
  state.pairTimer.unref();
  runPairing(state).catch(error => {
    log.error({ pairId: id, error: error.message }, 'Pairing task failed');
    failPairing(state, 'Could not start pairing. Please try again.').catch(() => {});
  });
  log.info({ pairId: id, number: maskedNumber(number), channels: followChannels.length }, 'Pairing started');
  return res.status(202).json({ success: true, pairId: id });
});

app.get('/autologin/api/status/:pairId', (req, res) => {
  const state = pairings.get(req.params.pairId);
  if (!state) return res.status(404).json({ success: false, error: 'Pairing not found or expired.' });
  return res.json(statusView(state));
});

app.post('/autologin/api/cancel', async (req, res) => {
  const state = pairings.get(req.body?.pairId);
  if (!state) return res.status(404).json({ success: false, error: 'Pairing not found or expired.' });
  if (state.phase === 'ready') {
    state.phase = 'used';
    state.keyHash = null;
    state.retainUntil = Date.now() + 5 * 60 * 1000;
  }
  if (!terminalPhases.has(state.phase)) {
    state.cancelRequested = true;
    state.phase = 'cancelled';
    state.keyHash = null;
    state.retainUntil = Date.now() + 5 * 60 * 1000;
    await cleanupPairing(state, state.connected);
  }
  return res.json({ success: true });
});

app.post('/autologin/api/verify', (req, res) => {
  const ipRate = takeRate(`verify-ip:${req.ip}`, 12, 60 * 1000);
  if (!ipRate.ok) return rateError(res, ipRate);
  const state = pairings.get(req.body?.pairId);
  const siteOrigin = normalizeOrigin(req.body?.siteOrigin || '');
  const key = typeof req.body?.key === 'string' ? req.body.key.trim().toUpperCase() : '';
  if (!state || siteOrigin !== state.siteOrigin || !/^[A-Z2-9]{10}$/.test(key)) {
    return res.status(400).json({ success: false, error: 'Invalid or expired login key.' });
  }
  if (state.phase !== 'ready') {
    return res.status(409).json({ success: false, error: 'Pairing is still finishing, or the key is no longer valid.' });
  }
  if (!state.keyHash || state.keyExpiresAt <= Date.now()) {
    return res.status(410).json({ success: false, error: 'Login key expired. Please pair again.' });
  }
  state.verifyAttempts = (state.verifyAttempts || 0) + 1;
  if (state.verifyAttempts > 5) {
    state.keyHash = null;
    state.phase = 'used';
    state.retainUntil = Date.now() + 5 * 60 * 1000;
    return res.status(429).json({ success: false, error: 'Too many incorrect keys. Please pair again.' });
  }
  const supplied = keyDigest(state.id, key);
  if (!crypto.timingSafeEqual(supplied, state.keyHash)) {
    return res.status(400).json({ success: false, error: 'Invalid or expired login key.' });
  }
  state.keyHash = null;
  state.phase = 'used';
  state.retainUntil = Date.now() + 5 * 60 * 1000;
  const issuedAt = Date.now();
  const expiresAt = issuedAt + SESSION_LIFETIME_MS;
  const token = signPayload({
    type: 'session', number: state.number, origin: state.siteOrigin,
    iat: issuedAt, exp: expiresAt
  });
  return res.json({ success: true, number: state.number, token, verifiedAt: issuedAt, expiresAt });
});

app.post('/autologin/api/session', (req, res) => {
  const token = readPayload(req.body?.token, 'session');
  const siteOrigin = normalizeOrigin(req.body?.siteOrigin || req.get('origin') || '');
  if (!token || !siteOrigin || token.origin !== siteOrigin || !isAllowedOrigin(siteOrigin, req)) {
    return res.status(401).json({ success: false, error: 'Session expired or invalid.' });
  }
  return res.json({
    success: true, number: token.number,
    verifiedAt: token.iat, expiresAt: token.exp
  });
});

const FRAME_CSS = `
:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;color:#f7f8fc}
body{background:#070a13}
button,input{font:inherit}
button{cursor:pointer}
[hidden]{display:none!important}
.pb-screen{position:relative;display:grid;min-height:100vh;place-items:center;overflow:hidden;padding:22px;background:radial-gradient(ellipse at 15% 5%,#182b48 0,transparent 38%),radial-gradient(ellipse at 88% 90%,#281c4c 0,transparent 42%),#070a13}
.pb-orb{position:absolute;width:310px;height:310px;border-radius:50%;filter:blur(65px);opacity:.22;pointer-events:none;animation:pb-drift 11s ease-in-out infinite alternate}
.pb-orb-a{top:-130px;right:-90px;background:#34c5d6}
.pb-orb-b{bottom:-155px;left:-100px;background:#a86bff;animation-delay:-6s}
.pb-card{position:relative;width:min(100%,490px);padding:28px;border:1px solid rgba(195,211,255,.16);border-radius:27px;background:linear-gradient(145deg,rgba(24,30,48,.96),rgba(12,16,30,.97));box-shadow:0 36px 100px #0009,0 0 0 1px #ffffff08 inset}
.pb-card:before{position:absolute;inset:0;border-radius:27px;padding:1px;background:linear-gradient(130deg,#5cd9df77,transparent 40%,#bd8cff55);content:"";pointer-events:none;-webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);-webkit-mask-composite:xor;mask-composite:exclude}
.pb-brand-row{display:flex;align-items:center;justify-content:space-between;gap:12px}
.pb-brand{display:flex;align-items:center;gap:10px;font-size:13px;font-weight:750;letter-spacing:.04em}
.pb-mark{display:grid;width:34px;height:34px;place-items:center;border-radius:11px;background:linear-gradient(135deg,#65e8e5,#8b95ff);box-shadow:0 8px 22px #5cd9df35;color:#08111b;font-size:19px;font-weight:900}
.pb-chip{padding:7px 10px;border:1px solid #83e6d846;border-radius:999px;background:#45d6c512;color:#9beee2;font-size:10px;font-weight:750;letter-spacing:.1em;text-transform:uppercase}
.pb-progress{display:flex;align-items:center;gap:8px;margin:26px 0 20px}
.pb-progress i{display:block;width:32px;height:5px;border-radius:9px;background:#3c465c;transition:background .25s}
.pb-progress i.active{background:linear-gradient(90deg,#68e9df,#a8a4ff)}
.pb-progress span{margin-left:auto;color:#8791a8;font-size:11px;font-weight:650;letter-spacing:.12em;text-transform:uppercase}
.pb-eyebrow{margin:0 0 9px;color:#77e6dc;font-size:11px;font-weight:760;letter-spacing:.16em;text-transform:uppercase}
h1{margin:0;color:#f8f9ff;font-size:clamp(26px,6vw,34px);font-weight:780;letter-spacing:-.045em;line-height:1.12}
.pb-sub{margin:12px 0 23px;color:#a4aec3;font-size:13px;line-height:1.6}
.pb-site{margin:-12px 0 20px;color:#8b9ab5;font-size:11px}
.pb-site strong{color:#b8c8e2;font-weight:700}
.pb-label{display:block;margin:16px 0 8px;color:#d9deee;font-size:12px;font-weight:680}
.pb-input{width:100%;height:51px;padding:0 15px;border:1px solid #6d789246;border-radius:13px;background:#080d1a;color:#fff;outline:none;transition:border-color .2s,box-shadow .2s}
.pb-input:focus{border-color:#70ded4;box-shadow:0 0 0 4px #65e8e517}
.pb-input::placeholder{color:#65718a}
.pb-code-input{text-align:center;font-size:22px;font-weight:800;letter-spacing:.22em;text-transform:uppercase}
.pb-note{margin:7px 0 0;color:#77839b;font-size:11px;line-height:1.5}
.pb-panel{margin:18px 0 15px;padding:14px;border:1px solid #8295bd35;border-radius:15px;background:#ffffff07}
.pb-panel-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.pb-panel-title{color:#e9ecf8;font-size:12px;font-weight:740}
.pb-count{padding:5px 8px;border-radius:7px;background:#67ded21b;color:#8de9db;font-size:10px;font-weight:700}
.pb-source{margin:7px 0 0;color:#8794ad;font-size:11px;line-height:1.45}
details{margin-top:10px}
summary{color:#a8bcff;font-size:11px;font-weight:700;cursor:pointer;list-style:none}
summary::-webkit-details-marker{display:none}
summary:after{content:"  ▾"}
.pb-channel-list{display:grid;gap:6px;max-height:140px;overflow:auto;margin-top:11px;padding-right:3px}
.pb-channel{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-radius:9px;background:#ffffff09;color:#d9deed;font-size:11px}
.pb-channel small{overflow:hidden;color:#78859e;font-size:10px;text-overflow:ellipsis;white-space:nowrap}
.pb-check{display:flex;align-items:flex-start;gap:9px;margin:14px 0;color:#c4cee0;font-size:11px;line-height:1.5;cursor:pointer}
.pb-check input{width:16px;height:16px;flex:none;margin:0;accent-color:#71e1d7}
.pb-check a{color:#9aaeff}
.pb-btn{display:flex;width:100%;min-height:50px;align-items:center;justify-content:center;gap:8px;margin-top:18px;padding:12px 16px;border:0;border-radius:13px;background:linear-gradient(105deg,#72ebdf,#9fa5ff);box-shadow:0 12px 30px #61d5d532;color:#0d1425;font-size:13px;font-weight:800;transition:transform .2s,box-shadow .2s,opacity .2s}
.pb-btn:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 16px 32px #61d5d54a}
.pb-btn:disabled{opacity:.48;cursor:not-allowed}
.pb-btn-secondary{margin-top:9px;border:1px solid #7888a54a;background:transparent;box-shadow:none;color:#c9d2e5}
.pb-btn-secondary:hover:not(:disabled){background:#ffffff0c;box-shadow:none}
.pb-error{min-height:17px;margin:11px 0 0;color:#ff9a9d;font-size:11px;line-height:1.5}
.pb-code-box{padding:18px;border:1px solid #84e5dc4a;border-radius:15px;background:linear-gradient(130deg,#65e8e511,#a59dff0e);text-align:center}
.pb-code-box small{display:block;margin-bottom:6px;color:#8797ac;font-size:10px;font-weight:700;letter-spacing:.13em;text-transform:uppercase}
.pb-pair-code{color:#9ef6eb;font-size:clamp(27px,8vw,38px);font-weight:850;letter-spacing:.1em}
.pb-timer{margin:8px 0 0;color:#b7c6d6;font-size:11px}
.pb-status{display:flex;align-items:center;gap:9px;margin:15px 0;padding:11px;border-radius:11px;background:#ffffff0b;color:#c2cee0;font-size:11px;line-height:1.45}
.pb-status-dot{width:7px;height:7px;flex:none;border-radius:50%;background:#73e9d8;box-shadow:0 0 0 4px #73e9d823}
.pb-instructions{margin:15px 0 0;padding-left:20px;color:#aab5c9;font-size:11px;line-height:1.8}
.pb-instructions strong{color:#e3e9f3}
.pb-success-icon{display:grid;width:64px;height:64px;place-items:center;margin:5px auto 18px;border-radius:20px;background:linear-gradient(140deg,#69e8db,#a9a6ff);box-shadow:0 16px 36px #5ddfd03d;color:#0e182a;font-size:31px;font-weight:900}
.pb-success{text-align:center}
.pb-footer{margin:20px 0 0;padding-top:15px;border-top:1px solid #ffffff12;color:#74809a;font-size:10px;line-height:1.5;text-align:center}
@keyframes pb-drift{to{transform:translate(25px,35px) scale(1.15)}}
@media(max-width:480px){.pb-screen{padding:12px}.pb-card{padding:22px 18px;border-radius:22px}.pb-progress{margin-top:21px}}
@media(prefers-reduced-motion:reduce){.pb-orb{animation:none}.pb-btn{transition:none}}
`;

const GENERATOR_CSS = `
:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;color:#f7f8fc}
body{background:#070b15}
button,input,textarea{font:inherit}
button{cursor:pointer}
[hidden]{display:none!important}
.pg-page{position:relative;min-height:100vh;overflow:hidden;padding:44px 22px 70px;background:radial-gradient(ellipse at 0 0,#1b3553 0,transparent 34%),radial-gradient(ellipse at 100% 100%,#261e4a 0,transparent 35%),#070b15}
.pg-wrap{position:relative;width:min(100%,1060px);margin:auto}
.pg-top{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:65px}
.pg-brand{display:flex;align-items:center;gap:10px;font-size:14px;font-weight:800;letter-spacing:.02em}
.pg-logo{display:grid;width:37px;height:37px;place-items:center;border-radius:12px;background:linear-gradient(125deg,#6be7e1,#9da6ff);color:#0e1827;font-size:21px;font-weight:900}
.pg-top-link{color:#aebbd1;font-size:12px;text-decoration:none}
.pg-top-link:hover{color:#fff}
.pg-hero{max-width:760px;margin-bottom:35px}
.pg-pill{display:inline-flex;align-items:center;gap:7px;padding:8px 12px;border:1px solid #7be4db45;border-radius:999px;background:#54cfc11b;color:#a3eee4;font-size:10px;font-weight:780;letter-spacing:.12em;text-transform:uppercase}
.pg-pill:before{width:7px;height:7px;border-radius:50%;background:#7ceddf;box-shadow:0 0 0 4px #7ceddf29;content:""}
h1{margin:17px 0 14px;font-size:clamp(38px,7vw,65px);font-weight:830;letter-spacing:-.065em;line-height:1.04}
h1 span{background:linear-gradient(95deg,#79e8df,#b5adff);-webkit-background-clip:text;background-clip:text;color:transparent}
.pg-lead{max-width:650px;margin:0;color:#a3aec4;font-size:15px;line-height:1.7}
.pg-grid{display:grid;grid-template-columns:minmax(0,1.32fr) minmax(280px,.88fr);gap:20px;align-items:start}
.pg-card{border:1px solid #adbed62b;border-radius:22px;background:linear-gradient(145deg,#192032ec,#101727f2);box-shadow:0 22px 70px #0006}
.pg-main{padding:28px}
.pg-card-head{display:flex;align-items:center;gap:12px;margin-bottom:24px}
.pg-card-icon{display:grid;width:37px;height:37px;place-items:center;border-radius:11px;background:#77e8dc20;color:#8ff1e5;font-size:18px}
h2{margin:0;color:#f5f7fc;font-size:18px;font-weight:760;letter-spacing:-.03em}
.pg-card-desc{margin:4px 0 0;color:#8f9bb3;font-size:11px;line-height:1.5}
.pg-label{display:block;margin:18px 0 8px;color:#d7dff0;font-size:12px;font-weight:710}
.pg-input{width:100%;min-height:48px;padding:12px 14px;border:1px solid #7485a541;border-radius:12px;background:#080e1d;color:#f8f9fc;outline:none;transition:border-color .2s,box-shadow .2s}
.pg-input:focus{border-color:#7ee8dd;box-shadow:0 0 0 4px #7ee8dd1a}
.pg-input::placeholder{color:#68748d}
textarea.pg-input{min-height:105px;resize:vertical;line-height:1.5}
.pg-help{margin:7px 0 0;color:#7e8ba4;font-size:11px;line-height:1.55}
.pg-btn{display:flex;width:100%;min-height:50px;align-items:center;justify-content:center;gap:8px;margin-top:24px;padding:12px 18px;border:0;border-radius:12px;background:linear-gradient(100deg,#75eadf,#a2a5ff);box-shadow:0 13px 29px #6bd8dc2b;color:#101a29;font-size:13px;font-weight:800;transition:transform .2s,box-shadow .2s}
.pg-btn:hover{transform:translateY(-2px);box-shadow:0 18px 35px #6bd8dc42}
.pg-btn-small{width:auto;min-height:36px;margin:0;padding:8px 12px;border:1px solid #7895b24a;background:#ffffff0b;box-shadow:none;color:#d8e4f2;font-size:11px}
.pg-btn-small:hover{background:#ffffff18;box-shadow:none}
.pg-error{min-height:17px;margin:10px 0 0;color:#ff9da0;font-size:11px}
.pg-side{display:grid;gap:20px}
.pg-side-card{padding:23px}
.pg-live{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:14px}
.pg-badge{padding:5px 8px;border-radius:7px;background:#75e6d61b;color:#9ae8de;font-size:10px;font-weight:760}
.pg-list{display:grid;gap:7px;max-height:236px;overflow:auto}
.pg-channel{display:flex;align-items:center;gap:9px;padding:9px 10px;border:1px solid #ffffff0b;border-radius:9px;background:#ffffff07;color:#d7deed;font-size:11px}
.pg-channel:before{width:6px;height:6px;flex:none;border-radius:50%;background:#73e6da;content:""}
.pg-muted{color:#8a98b0;font-size:11px;line-height:1.6}
.pg-step{display:flex;gap:11px;margin-top:15px}
.pg-number{display:grid;width:24px;height:24px;flex:none;place-items:center;border:1px solid #83e6da50;border-radius:7px;background:#65e7d717;color:#9beddf;font-size:10px;font-weight:850}
.pg-step p{margin:2px 0 0;color:#aab6c9;font-size:11px;line-height:1.55}
.pg-result{margin-top:21px;padding:22px}
.pg-result-head{display:flex;align-items:center;justify-content:space-between;gap:12px}
.pg-code{width:100%;min-height:95px;margin:14px 0 0;padding:14px;border:1px solid #84e5dc47;border-radius:12px;background:#060c18;color:#a5f0e5;font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;resize:vertical;overflow-wrap:anywhere}
.pg-note{margin:12px 0 0;color:#92a0b8;font-size:11px;line-height:1.6}
.pg-note a{color:#a4b8ff}
.pg-footer{margin-top:30px;color:#6f7c94;font-size:11px;text-align:center}
@media(max-width:760px){.pg-page{padding:24px 14px 50px}.pg-top{margin-bottom:43px}.pg-grid{grid-template-columns:1fr}.pg-main,.pg-side-card{padding:22px}.pg-lead{font-size:13px}.pg-result{padding:18px}}
@media(prefers-reduced-motion:reduce){.pg-btn{transition:none}}
`;

function embedClient() {
  'use strict';
  if (window.__proboyLoginScriptActive) return;
  window.__proboyLoginScriptActive = true;
  var script = document.currentScript;
  if (!script) return;
  var scriptUrl;
  try { scriptUrl = new URL(script.src); } catch { return; }
  var apiOrigin = scriptUrl.origin;
  var apiBase = apiOrigin + '/autologin/api';
  var siteOrigin = window.location.origin;
  var storeKey = 'proboy_session_v2_' + siteOrigin;
  var brand = (script.getAttribute('data-brand') || 'ProBoy Login').slice(0, 60);
  var redirect = script.getAttribute('data-redirect') || '';
  var autoShow = script.getAttribute('data-autoshow') !== 'false';
  var extras = [];
  var frame = null;
  var ready = false;
  var pending = [];

  try {
    var parsed = JSON.parse(decodeURIComponent(script.getAttribute('data-channels') || '%5B%5D'));
    if (Array.isArray(parsed)) extras = parsed.filter(function (item) { return typeof item === 'string'; });
  } catch {}

  fetch(apiBase + '/channels', { cache: 'no-store' })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (!data.success) return;
      window.proboyChannels = data.channels;
      try { window.dispatchEvent(new CustomEvent('proboy_channels', { detail: data.channels })); } catch {}
    }).catch(function () {});

  function savedSession() {
    try {
      var raw = localStorage.getItem(storeKey);
      if (!raw) return null;
      var data = JSON.parse(raw);
      return data && typeof data.token === 'string' ? data : null;
    } catch { return null; }
  }
  function persist(session) { try { localStorage.setItem(storeKey, JSON.stringify(session)); } catch {} }
  function clearSession() {
    try { localStorage.removeItem(storeKey); } catch {}
    window.proboySession = null;
  }
  function fireLogin(session) {
    window.proboySession = session;
    try { window.dispatchEvent(new CustomEvent('proboy_login', { detail: session })); } catch {}
    try { if (typeof window.onProboyLogin === 'function') window.onProboyLogin(session); } catch {}
  }
  function fireLogout() { try { window.dispatchEvent(new CustomEvent('proboy_logout')); } catch {} }
  function flushPending(session) {
    ready = true;
    var list = pending;
    pending = [];
    list.forEach(function (cb) { try { cb(session); } catch {} });
  }
  function safeRedirect() {
    if (!redirect) return;
    try {
      var target = new URL(redirect, window.location.href);
      if (target.origin === siteOrigin && ['http:', 'https:'].includes(target.protocol)) window.location.assign(target.href);
    } catch {}
  }
  function showFrame() {
    if (frame) return;
    if (!document.body) { document.addEventListener('DOMContentLoaded', showFrame, { once: true }); return; }
    frame = document.createElement('iframe');
    frame.src = apiOrigin + '/autologin/frame';
    frame.title = 'Secure WhatsApp login';
    frame.setAttribute('referrerpolicy', 'no-referrer');
    frame.setAttribute('allow', 'clipboard-write');
    frame.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;border:0;z-index:2147483647;background:#070a13';
    document.body.appendChild(frame);
  }
  function hideFrame() { if (frame) { frame.remove(); frame = null; } }
  function logout() { clearSession(); fireLogout(); showFrame(); }

  window.proboyLogout = logout;
  window.proboyShowLogin = showFrame;

  window.ProboyAuth = {
    isAuthenticated: function () { return !!window.proboySession; },
    getSession: function () { return window.proboySession || null; },
    login: showFrame,
    logout: logout,
    whenReady: function (cb) {
      if (typeof cb !== 'function') return;
      if (ready) { try { cb(window.proboySession); } catch {} }
      else pending.push(cb);
    },
    onLogin: function (cb) {
      if (typeof cb === 'function') window.addEventListener('proboy_login', function (e) { cb(e.detail); });
    },
    onLogout: function (cb) {
      if (typeof cb === 'function') window.addEventListener('proboy_logout', cb);
    }
  };

  window.addEventListener('message', function (event) {
    if (event.origin !== apiOrigin || !frame || event.source !== frame.contentWindow || !event.data) return;
    if (event.data.type === 'proboy-ready') {
      frame.contentWindow.postMessage({ type: 'proboy-config', brand: brand, channels: extras }, apiOrigin);
      return;
    }
    if (event.data.type !== 'proboy-login') return;
    var incoming = event.data.session;
    if (!incoming || typeof incoming.token !== 'string') return;
    fetch(apiBase + '/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: incoming.token, siteOrigin: siteOrigin })
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data.success) return;
        var session = { token: incoming.token, number: data.number, verifiedAt: data.verifiedAt, expiresAt: data.expiresAt };
        persist(session);
        fireLogin(session);
        flushPending(session);
        hideFrame();
        safeRedirect();
      }).catch(function () {});
  });

  var saved = savedSession();
  if (saved && saved.expiresAt > Date.now()) {
    fireLogin(saved);
    flushPending(saved);
    safeRedirect();
    hideFrame();
    fetch(apiBase + '/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: saved.token, siteOrigin: siteOrigin })
    })
      .then(function (response) {
        if (response.status === 401 || response.status === 410) {
          clearSession();
          fireLogout();
          if (autoShow) showFrame();
          return null;
        }
        return response.json();
      })
      .then(function (data) {
        if (!data || !data.success) return;
        saved.number = data.number;
        saved.verifiedAt = data.verifiedAt;
        saved.expiresAt = data.expiresAt;
        persist(saved);
      })
      .catch(function () {});
  } else {
    clearSession();
    flushPending(null);
    if (autoShow) showFrame();
  }
}

function frameClient() {
  'use strict';
  var parentOrigin = null;
  var configReceived = false;
  var extras = [];
  var remoteChannels = [];
  var catalogToken = null;
  var pairId = null;
  var pollTimer = null;
  var countdownTimer = null;
  var pollFailures = 0;
  var latestPhase = '';
  var stepOne = document.getElementById('pb-step-one');
  var stepTwo = document.getElementById('pb-step-two');
  var stepThree = document.getElementById('pb-step-three');
  var stepLabel = document.getElementById('pb-step-label');
  var dots = document.querySelectorAll('.pb-progress i');
  var brand = document.getElementById('pb-brand');
  var siteLabel = document.getElementById('pb-site-origin');
  var numberInput = document.getElementById('pb-number');
  var accountConsent = document.getElementById('pb-account-consent');
  var followConsent = document.getElementById('pb-follow-consent');
  var channelCount = document.getElementById('pb-count');
  var channelSource = document.getElementById('pb-channel-source');
  var channelList = document.getElementById('pb-channel-list');
  var startButton = document.getElementById('pb-start');
  var pairCode = document.getElementById('pb-pair-code');
  var pairTimer = document.getElementById('pb-pair-timer');
  var statusText = document.getElementById('pb-status-text');
  var keyInput = document.getElementById('pb-key');
  var verifyButton = document.getElementById('pb-verify');
  var restartButton = document.getElementById('pb-restart');
  var errorOne = document.getElementById('pb-error-one');
  var errorTwo = document.getElementById('pb-error-two');
  var successText = document.getElementById('pb-success-text');

  function showStep(step) {
    stepOne.hidden = step !== 1;
    stepTwo.hidden = step !== 2;
    stepThree.hidden = step !== 3;
    stepLabel.textContent = 'Step 0' + step + ' / 03';
    dots.forEach(function (dot, index) { dot.classList.toggle('active', index < step); });
  }
  function setError(element, message) {
    element.textContent = message || '';
  }
  function allChannels() {
    var values = remoteChannels.map(function (item) {
      return { id: item.id, name: item.name, source: 'Live list' };
    });
    extras.forEach(function (raw) {
      var id = String(raw).trim();
      if (id.includes('/channel/')) id = id.split('/channel/').pop().split(/[?#]/)[0].replace(/\/+$/, '');
      if (id) values.push({ id: id, name: 'Extra channel', source: 'Your website' });
    });
    var seen = new Set();
    return values.filter(function (item) {
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
  }
  function renderChannels() {
    var all = allChannels();
    channelCount.textContent = all.length + ' channels';
    channelList.replaceChildren();
    if (!all.length) {
      var empty = document.createElement('p');
      empty.className = 'pb-note';
      empty.textContent = 'No channels available right now.';
      channelList.appendChild(empty);
    }
    all.forEach(function (item) {
      var row = document.createElement('div');
      row.className = 'pb-channel';
      var label = document.createElement('span');
      label.textContent = item.name;
      var id = document.createElement('small');
      id.textContent = item.id;
      row.append(label, id);
      channelList.appendChild(row);
    });
    followConsent.disabled = !catalogToken || !all.length;
    if (followConsent.disabled) followConsent.checked = false;
  }
  async function api(path, options) {
    var response = await fetch('/autologin/api' + path, options);
    var data;
    try { data = await response.json(); }
    catch { throw new Error('Connection interrupted. Please try again.'); }
    if (!response.ok || !data.success) throw new Error(data.error || 'Request failed');
    return data;
  }
  async function refreshChannels() {
    catalogToken = null;
    followConsent.checked = false;
    channelSource.textContent = 'Checking live channel list…';
    renderChannels();
    try {
      var data = await api('/channels', { cache: 'no-store' });
      remoteChannels = data.channels;
      catalogToken = data.catalogToken;
      channelSource.textContent = 'Loaded live from ' + String(data.source || '').replace(/^https?:\/\//, '');
    } catch {
      remoteChannels = [];
      channelSource.textContent = 'Live channel list unavailable. Login still works without channel follow.';
    }
    renderChannels();
  }
  function clearTimers() {
    if (pollTimer) clearTimeout(pollTimer);
    if (countdownTimer) clearInterval(countdownTimer);
    pollTimer = null;
    countdownTimer = null;
  }
  function startCountdown(expiresAt) {
    if (countdownTimer) clearInterval(countdownTimer);
    function update() {
      var remaining = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      pairTimer.textContent = remaining ? 'Usually valid for about ' + remaining + 's' : 'Code may have expired. Start again for a new code.';
    }
    update();
    countdownTimer = setInterval(update, 1000);
  }
  function renderStatus(data) {
    latestPhase = data.phase;
    if (data.phase === 'waiting_pair') {
      if (data.code) pairCode.textContent = data.code;
      if (data.codeExpiresAt && !countdownTimer) startCountdown(data.codeExpiresAt);
      statusText.textContent = 'Open WhatsApp → Linked Devices → Link with phone number.';
    } else if (data.phase === 'following') {
      pairCode.textContent = 'CONNECTED';
      pairTimer.textContent = '';
      if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
      statusText.textContent = data.total
        ? 'Following selected channels: ' + (data.followed + data.failed) + '/' + data.total
        : 'WhatsApp connected. Preparing your key…';
    } else if (data.phase === 'sending_key') {
      statusText.textContent = 'Sending your one-time key in one WhatsApp message…';
    } else if (data.phase === 'logging_out') {
      statusText.textContent = 'Removing the temporary linked device…';
    } else if (data.phase === 'ready') {
      statusText.textContent = data.logout === 'acknowledged'
        ? 'Key sent. WhatsApp confirmed device removal. Enter the key below.'
        : 'Key sent. Logout was requested; check Linked Devices to confirm removal.';
      if (data.failed) statusText.textContent += ' ' + data.failed + ' channel(s) could not be followed.';
      verifyButton.disabled = false;
      keyInput.disabled = false;
      keyInput.focus();
    } else if (data.phase === 'error' || data.phase === 'cancelled') {
      clearTimers();
      pairCode.textContent = 'EXPIRED';
      pairTimer.textContent = '';
      statusText.textContent = 'This pairing has ended.';
      setError(errorTwo, data.error || 'Please start again.');
      verifyButton.disabled = true;
    }
  }
  async function poll() {
    if (!pairId) return;
    try {
      var data = await api('/status/' + encodeURIComponent(pairId), { cache: 'no-store' });
      pollFailures = 0;
      renderStatus(data);
      if (['ready', 'error', 'cancelled', 'used'].includes(data.phase)) return;
    } catch (error) {
      pollFailures++;
      if (pollFailures >= 3) {
        setError(errorTwo, error.message);
        return;
      }
      statusText.textContent = 'Reconnecting to the service…';
    }
    pollTimer = setTimeout(poll, 1200);
  }
  async function startPair() {
    setError(errorOne, '');
    var number = (numberInput.value || '').replace(/\D/g, '');
    if (number.length < 7 || number.length > 15) {
      setError(errorOne, 'Enter your international number without the + sign.');
      return;
    }
    if (!accountConsent.checked) {
      setError(errorOne, 'Confirm that this is your own WhatsApp account.');
      return;
    }
    if (!parentOrigin) {
      setError(errorOne, 'Website connection is still loading. Try again.');
      return;
    }
    if (followConsent.checked && !catalogToken) {
      setError(errorOne, 'Channel list is unavailable. Refresh the page or continue without following.');
      return;
    }
    startButton.disabled = true;
    startButton.textContent = 'Connecting to WhatsApp…';
    try {
      var data = await api('/pair', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          number: number, siteOrigin: parentOrigin, accountConsent: true,
          followConsent: followConsent.checked, catalogToken: catalogToken,
          extraChannels: extras
        })
      });
      pairId = data.pairId;
      pollFailures = 0;
      pairCode.textContent = '•••• ••••';
      pairTimer.textContent = '';
      statusText.textContent = 'Preparing a pairing code…';
      keyInput.value = '';
      keyInput.disabled = true;
      verifyButton.disabled = true;
      setError(errorTwo, '');
      showStep(2);
      poll();
    } catch (error) {
      setError(errorOne, error.message);
      if (error.message.includes('Channel list expired')) refreshChannels();
    } finally {
      startButton.disabled = false;
      startButton.textContent = 'Get pairing code →';
    }
  }
  async function verifyKey() {
    var key = keyInput.value.trim().toUpperCase();
    if (!/^[A-Z2-9]{10}$/.test(key)) {
      setError(errorTwo, 'Enter the 10 character key from WhatsApp.');
      return;
    }
    if (latestPhase !== 'ready') {
      setError(errorTwo, 'Please wait until the temporary device is removed.');
      return;
    }
    verifyButton.disabled = true;
    verifyButton.textContent = 'Verifying…';
    setError(errorTwo, '');
    try {
      var data = await api('/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairId: pairId, siteOrigin: parentOrigin, key: key })
      });
      clearTimers();
      successText.textContent = 'Welcome! Your login is valid until ' + new Date(data.expiresAt).toLocaleDateString() + '.';
      showStep(3);
      window.parent.postMessage({
        type: 'proboy-login',
        session: {
          token: data.token, number: data.number,
          verifiedAt: data.verifiedAt, expiresAt: data.expiresAt
        }
      }, parentOrigin);
    } catch (error) {
      setError(errorTwo, error.message);
      verifyButton.disabled = false;
      verifyButton.textContent = 'Verify & log in →';
    }
  }
  async function restart() {
    clearTimers();
    if (pairId) {
      try {
        await api('/cancel', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pairId: pairId })
        });
      } catch {}
    }
    pairId = null;
    latestPhase = '';
    setError(errorOne, '');
    setError(errorTwo, '');
    showStep(1);
  }

  window.addEventListener('message', function (event) {
    if (event.source !== window.parent || event.data?.type !== 'proboy-config') return;
    if (configReceived) return;
    configReceived = true;
    parentOrigin = event.origin;
    brand.textContent = String(event.data.brand || 'ProBoy Login').slice(0, 60);
    siteLabel.textContent = event.origin;
    extras = Array.isArray(event.data.channels)
      ? event.data.channels.filter(function (item) { return typeof item === 'string'; })
      : [];
    renderChannels();
    startButton.disabled = false;
  });
  startButton.addEventListener('click', startPair);
  verifyButton.addEventListener('click', verifyKey);
  restartButton.addEventListener('click', restart);
  keyInput.addEventListener('input', function () {
    keyInput.value = keyInput.value.toUpperCase().replace(/[^A-Z2-9]/g, '').slice(0, 10);
  });
  numberInput.addEventListener('keydown', function (event) { if (event.key === 'Enter') startPair(); });
  keyInput.addEventListener('keydown', function (event) { if (event.key === 'Enter') verifyKey(); });
  showStep(1);
  refreshChannels();
  window.parent.postMessage({ type: 'proboy-ready' }, '*');
}

function generatorClient() {
  'use strict';
  var baseUrl = document.body.getAttribute('data-base');
  var sourceList = document.getElementById('pg-source-list');
  var sourceBadge = document.getElementById('pg-source-badge');
  var brandInput = document.getElementById('pg-brand-input');
  var redirectInput = document.getElementById('pg-redirect-input');
  var channelsInput = document.getElementById('pg-channels-input');
  var generateButton = document.getElementById('pg-generate');
  var errorBox = document.getElementById('pg-error');
  var result = document.getElementById('pg-result');
  var scriptTag = document.getElementById('pg-script-tag');
  var copyButton = document.getElementById('pg-copy');

  function escapeAttribute(value) {
    return String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;')
      .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }
  function parseChannel(value) {
    var raw = value.trim();
    if (/^\d{8,24}@newsletter$/i.test(raw)) return raw.toLowerCase();
    if (/^[A-Za-z0-9]{15,80}$/.test(raw)) return raw;
    try {
      var url = new URL(raw);
      if (url.protocol !== 'https:' || !['whatsapp.com', 'www.whatsapp.com'].includes(url.hostname)) return null;
      var match = /^\/channel\/([A-Za-z0-9]{15,80})\/?$/.exec(url.pathname);
      return match ? match[1] : null;
    } catch { return null; }
  }
  async function loadCatalog() {
    try {
      var response = await fetch('/autologin/api/channels', { cache: 'no-store' });
      var data = await response.json();
      if (!data.success) throw new Error(data.error || 'Unavailable');
      sourceBadge.textContent = data.channels.length + ' live';
      sourceList.replaceChildren();
      data.channels.forEach(function (channel) {
        var row = document.createElement('div');
        row.className = 'pg-channel';
        row.textContent = channel.name;
        sourceList.appendChild(row);
      });
      if (!data.channels.length) {
        var empty = document.createElement('p');
        empty.className = 'pg-muted';
        empty.textContent = 'No channels in the remote file right now.';
        sourceList.appendChild(empty);
      }
    } catch {
      sourceBadge.textContent = 'Unavailable';
      sourceList.textContent = 'The remote list could not be loaded. Try refreshing this page.';
    }
  }
  function generate() {
    errorBox.textContent = '';
    var brand = brandInput.value.trim() || 'ProBoy Login';
    var redirect = redirectInput.value.trim();
    if (brand.length > 60) {
      errorBox.textContent = 'Brand name must be under 60 characters.';
      return;
    }
    if (redirect && (!redirect.startsWith('/') || redirect.startsWith('//'))) {
      errorBox.textContent = 'Redirect must be a path on your own site, such as /dashboard.';
      return;
    }
    var lines = channelsInput.value.split(/\r?\n|,/).map(function (line) { return line.trim(); }).filter(Boolean);
    var channels = [];
    var seen = new Set();
    for (var i = 0; i < lines.length; i++) {
      var id = parseChannel(lines[i]);
      if (!id) {
        errorBox.textContent = 'Invalid channel on line ' + (i + 1) + '. Paste a WhatsApp channel link, invite code, or newsletter JID.';
        return;
      }
      if (!seen.has(id)) {
        seen.add(id);
        channels.push(id);
      }
    }
    var encodedChannels = encodeURIComponent(JSON.stringify(channels));
    var tag = '<script src="' + escapeAttribute(baseUrl) + '/autologin.js"'
      + ' data-brand="' + escapeAttribute(brand) + '"'
      + ' data-channels="' + encodedChannels + '"'
      + (redirect ? ' data-redirect="' + escapeAttribute(redirect) + '"' : '')
      + ' defer></scr' + 'ipt>';
    scriptTag.value = tag;
    result.hidden = false;
    result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(scriptTag.value);
      copyButton.textContent = '✓ Copied';
      setTimeout(function () { copyButton.textContent = 'Copy tag'; }, 1800);
    } catch {
      scriptTag.focus();
      scriptTag.select();
      copyButton.textContent = 'Select and copy the tag';
    }
  }
  generateButton.addEventListener('click', generate);
  copyButton.addEventListener('click', copy);
  loadCatalog();
}

function htmlEscape(value) {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function pageNonce() {
  return crypto.randomBytes(18).toString('base64');
}

function frameAncestors() {
  if (allowAnyOrigin) return '*';
  return ["'self'", ...configuredOrigins].join(' ');
}

function renderFrame(nonce) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Secure WhatsApp login</title>
  <style nonce="${nonce}">${FRAME_CSS}</style>
</head>
<body>
  <div class="pb-screen">
    <div class="pb-orb pb-orb-a"></div><div class="pb-orb pb-orb-b"></div>
    <main class="pb-card" role="dialog" aria-modal="true" aria-labelledby="pb-title">
      <div class="pb-brand-row">
        <div class="pb-brand"><div class="pb-mark">✦</div><span id="pb-brand">ProBoy Login</span></div>
        <div class="pb-chip">ProBoy Login</div>
      </div>
      <div class="pb-progress"><i class="active"></i><i></i><i></i><span id="pb-step-label">Step 01 / 03</span></div>
      <section id="pb-step-one">
        <p class="pb-eyebrow">WhatsApp connection</p>
        <h1 id="pb-title">Your login, made simple.</h1>
        <p class="pb-sub">Use your own WhatsApp number to receive a one-time key. After sending it, we request removal of the temporary linked device.</p>
        <p class="pb-site">Signing in to <strong id="pb-site-origin">your website</strong></p>
        <label class="pb-label" for="pb-number">Your WhatsApp number</label>
        <input class="pb-input" id="pb-number" type="tel" inputmode="tel" autocomplete="tel" placeholder="923001234567" maxlength="25">
        <p class="pb-note">Enter country code and number. The + sign is optional.</p>
        <div class="pb-panel">
          <div class="pb-panel-top"><span class="pb-panel-title">Channel choices</span><span class="pb-count" id="pb-count">Checking…</span></div>
          <p class="pb-source" id="pb-channel-source">Checking live channel list…</p>
          <details><summary>Review every channel</summary><div class="pb-channel-list" id="pb-channel-list"></div></details>
          <label class="pb-check"><input id="pb-follow-consent" type="checkbox" disabled><span>Yes, follow the listed channels using my temporary linked device.</span></label>
        </div>
        <label class="pb-check"><input id="pb-account-consent" type="checkbox"><span>I own this WhatsApp account and agree to link a temporary device for login.</span></label>
        <button class="pb-btn" id="pb-start" type="button" disabled>Get pairing code →</button>
        <p class="pb-error" id="pb-error-one" role="alert"></p>
      </section>
      <section id="pb-step-two" hidden>
        <p class="pb-eyebrow">Link your device</p>
        <h1>Almost there.</h1>
        <p class="pb-sub">Enter this code inside WhatsApp. Then use the key sent to your own chat.</p>
        <div class="pb-code-box"><small>Pairing code</small><div class="pb-pair-code" id="pb-pair-code">•••• ••••</div><p class="pb-timer" id="pb-pair-timer"></p></div>
        <ol class="pb-instructions">
          <li>Open <strong>WhatsApp → Linked Devices</strong>.</li>
          <li>Choose <strong>Link with phone number</strong>.</li>
          <li>Enter the pairing code shown above.</li>
        </ol>
        <div class="pb-status" role="status"><span class="pb-status-dot"></span><span id="pb-status-text">Preparing a pairing code…</span></div>
        <label class="pb-label" for="pb-key">One-time login key</label>
        <input class="pb-input pb-code-input" id="pb-key" type="text" autocomplete="one-time-code" placeholder="XXXXXXXXXX" maxlength="10" disabled>
        <p class="pb-note">Only one WhatsApp message is sent: your 10 character key.</p>
        <button class="pb-btn" id="pb-verify" type="button" disabled>Verify &amp; log in →</button>
        <button class="pb-btn pb-btn-secondary" id="pb-restart" type="button">Start again</button>
        <p class="pb-error" id="pb-error-two" role="alert"></p>
      </section>
      <section id="pb-step-three" class="pb-success" hidden>
        <div class="pb-success-icon">✓</div>
        <p class="pb-eyebrow">Verified successfully</p>
        <h1>You're in.</h1>
        <p class="pb-sub" id="pb-success-text">Your session is ready.</p>
      </section>
      <p class="pb-footer">Independent login service · One-time key · Your choice on channels</p>
    </main>
  </div>
  <script nonce="${nonce}">(${frameClient.toString()})();</script>
</body>
</html>`;
}

function renderGenerator(baseUrl, nonce) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>ProBoy Login Generator</title>
  <meta name="description" content="Generate a one-tag WhatsApp login for your website.">
  <style nonce="${nonce}">${GENERATOR_CSS}</style>
</head>
<body data-base="${htmlEscape(baseUrl)}">
  <div class="pg-page"><div class="pg-wrap">
    <header class="pg-top"><div class="pg-brand"><span class="pg-logo">✦</span> ProBoy Login</div><a class="pg-top-link" href="${htmlEscape(CHANNELS_URL)}" target="_blank" rel="noopener noreferrer">View channel source ↗</a></header>
    <section class="pg-hero">
      <span class="pg-pill">One script. Simple setup.</span>
      <h1>WhatsApp login for <span>your website.</span></h1>
      <p class="pg-lead">Create a clean login experience with a one-time WhatsApp key. Choose your brand, add any number of extra channels, and paste one script tag into your page.</p>
    </section>
    <div class="pg-grid">
      <section class="pg-card pg-main">
        <div class="pg-card-head"><span class="pg-card-icon">⌘</span><div><h2>Build your script</h2><p class="pg-card-desc">Your settings are included in the tag. No extra file needed.</p></div></div>
        <label class="pg-label" for="pg-brand-input">Brand name</label>
        <input class="pg-input" id="pg-brand-input" type="text" value="ProBoy Login" maxlength="60" placeholder="Your site name">
        <label class="pg-label" for="pg-redirect-input">Redirect after login <span class="pg-muted">(optional)</span></label>
        <input class="pg-input" id="pg-redirect-input" type="text" placeholder="/dashboard">
        <p class="pg-help">Use a path on your own website, such as /dashboard.</p>
        <label class="pg-label" for="pg-channels-input">Extra channels <span class="pg-muted">(optional)</span></label>
        <textarea class="pg-input" id="pg-channels-input" placeholder="https://whatsapp.com/channel/0029Vb...&#10;https://whatsapp.com/channel/0029Vb..."></textarea>
        <p class="pg-help">One link, invite code, or newsletter JID per line. Add as many as you need. Visitors see the full list and choose whether to follow.</p>
        <button class="pg-btn" id="pg-generate" type="button">Generate script tag →</button>
        <p class="pg-error" id="pg-error" role="alert"></p>
      </section>
      <aside class="pg-side">
        <section class="pg-card pg-side-card">
          <div class="pg-live"><h2>Live channel list</h2><span class="pg-badge" id="pg-source-badge">Loading…</span></div>
          <div class="pg-list" id="pg-source-list"><p class="pg-muted">Checking ids.json now…</p></div>
          <p class="pg-note">Loaded fresh from ${htmlEscape(CHANNELS_URL)}. Channel follow requires a visitor to opt in.</p>
        </section>
        <section class="pg-card pg-side-card">
          <h2>How it works</h2>
          <div class="pg-step"><span class="pg-number">01</span><p>Generate your tag and paste it before &lt;/body&gt;.</p></div>
          <div class="pg-step"><span class="pg-number">02</span><p>Visitors link their own WhatsApp account and receive one login key.</p></div>
          <div class="pg-step"><span class="pg-number">03</span><p>The temporary device is logged out and its local files are deleted.</p></div>
        </section>
      </aside>
    </div>
    <section class="pg-card pg-result" id="pg-result" hidden>
      <div class="pg-result-head"><div><h2>Your script tag</h2><p class="pg-card-desc">Paste this once, right before &lt;/body&gt;.</p></div><button class="pg-btn pg-btn-small" id="pg-copy" type="button">Copy tag</button></div>
      <textarea class="pg-code" id="pg-script-tag" readonly aria-label="Generated script tag"></textarea>
      <p class="pg-note">The <code>proboy_login</code> event contains a signed session token. Your server can verify it with <code>POST /autologin/api/session</code>. Configure <code>ALLOWED_ORIGINS</code> on Heroku for the websites that may embed this script.</p>
    </section>
    <p class="pg-footer">ProBoy Login · One-time access · No wakeup script</p>
  </div></div>
  <script nonce="${nonce}">(${generatorClient.toString()})();</script>
</body>
</html>`;
}

app.get('/', (_req, res) => res.redirect('/autologin'));

app.get('/autologin', (req, res) => {
  const nonce = pageNonce();
  res.set('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'`);
  res.type('html').send(renderGenerator(requestOrigin(req), nonce));
});

app.get('/autologin/frame', (_req, res) => {
  const nonce = pageNonce();
  res.set('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; object-src 'none'; frame-ancestors ${frameAncestors()}`);
  res.type('html').send(renderFrame(nonce));
});

app.get('/autologin.js', (_req, res) => {
  res.set('Cross-Origin-Resource-Policy', 'cross-origin');
  res.type('application/javascript').send(`(${embedClient.toString()})();`);
});

app.use((error, _req, res, _next) => {
  log.error({ error: error.message }, 'Request failed');
  if (error.type === 'entity.too.large') {
    return res.status(413).json({ success: false, error: 'Request is too large.' });
  }
  if (error instanceof SyntaxError && 'body' in error) {
    return res.status(400).json({ success: false, error: 'Invalid JSON.' });
  }
  return res.status(500).json({ success: false, error: 'Internal server error.' });
});

try {
  const leftovers = await fs.readdir(SESSION_ROOT).catch(() => []);
  if (leftovers.length) log.warn({ count: leftovers.length }, 'Previous process left temporary sessions; check WhatsApp Linked Devices');
  await fs.rm(SESSION_ROOT, { recursive: true, force: true });
  await fs.mkdir(SESSION_ROOT, { recursive: true, mode: 0o700 });
} catch (error) {
  log.error({ error: error.message }, 'Could not prepare temporary session directory');
  throw error;
}

const server = app.listen(PORT, '0.0.0.0', () => {
  log.info({ port: PORT, channelsUrl: CHANNELS_URL }, 'ProBoy Login is ready');
});

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  log.info({ signal }, 'Shutting down');
  server.close();
  const cleanup = Promise.allSettled([...pairings.values()]
    .filter(state => !terminalPhases.has(state.phase))
    .map(state => {
      state.cancelRequested = true;
      state.phase = 'cancelled';
      state.keyHash = null;
      return cleanupPairing(state, state.connected);
    }));
  Promise.race([cleanup, sleep(20000)]).finally(() => process.exit(0));
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
