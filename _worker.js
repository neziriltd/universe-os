/* UniVerse-OS™ – accounts & sign-in (Cloudflare Pages + its own D1 database, universe-os-db)
   • Open sign-up for members; the owner and administrators manage everyone else.
   • Each person's UniVerse-OS data (posts, wallet, courses, settings…) follows their account – private to them.
   • Role doors, Face ID / fingerprint (passkeys), QR sign-in, two-step, backup codes, owner key, email/text codes,
     lock-outs, devices, sign-in rules, maintenance mode, lockdown, security log.
   Needs a D1 database bound as DB. Optional secrets: SETUP_CODE, ANTHROPIC_API_KEY, AI_MODEL, RESEND_API_KEY + MAIL_FROM,
   TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN + TWILIO_FROM (or TWILIO_MESSAGING_SERVICE_SID), OWNER_RECOVERY_HASH.
   © 2026 Saimir Neziri. All rights reserved. */
/* Owner recovery key fingerprint (SHA-256) – UniVerse-OS's own key. The key itself is never stored here. */
const OWNER_RECOVERY_HASH = '045fac8bf0fa7a47ebd92c9cc64fd3bb6a94bc29cf9f5d277d288111716ce493';
const OWNER_RECOVERY_EXTRA = [];
/* Set-up code fingerprint: the very first owner account can only be created with the private set-up code (or a SETUP_CODE secret). */
const SETUP_HASH = 'f4e522e70c248ecc88284291ac81eeb9e05e675c720f1ae42d0c7e8fffb27314';
/* ---------- Passkeys (Face ID, Touch ID, fingerprint, Windows Hello) – WebAuthn checks, no extra libraries ----------
   © 2026 Saimir Neziri. All rights reserved. */
const PK = (() => {
  const te = new TextEncoder();
  const b64u = b => { let s = ''; const a = new Uint8Array(b); for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const unb64u = s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const r = atob(s); const a = new Uint8Array(r.length); for (let i = 0; i < r.length; i++) a[i] = r.charCodeAt(i); return a; };
  const sha = async b => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
  const eq = (a, b) => { if (a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i]; return x === 0; };
  const rand = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
  // minimal CBOR decoder (enough for WebAuthn)
  function cbor(buf) { const a = new Uint8Array(buf); let p = 0;
    const len = ai => { if (ai < 24) return ai; if (ai === 24) return a[p++]; if (ai === 25) { const v = (a[p] << 8) | a[p + 1]; p += 2; return v; } if (ai === 26) { const v = ((a[p] << 24) >>> 0) + (a[p + 1] << 16) + (a[p + 2] << 8) + a[p + 3]; p += 4; return v; } throw new Error('cbor length'); };
    const item = () => { const b = a[p++]; const mt = b >> 5, ai = b & 31;
      if (mt === 0) return len(ai); if (mt === 1) return -1 - len(ai);
      if (mt === 2) { const n = len(ai); const v = a.slice(p, p + n); p += n; return v; }
      if (mt === 3) { const n = len(ai); const v = new TextDecoder().decode(a.slice(p, p + n)); p += n; return v; }
      if (mt === 4) { const n = len(ai); const v = []; for (let i = 0; i < n; i++) v.push(item()); return v; }
      if (mt === 5) { const n = len(ai); const v = new Map(); for (let i = 0; i < n; i++) { const k = item(); v.set(k, item()); } return v; }
      if (mt === 7) { if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null; }
      throw new Error('cbor type'); };
    const v = item(); return { v, end: p }; }
  function authData(ad) { ad = new Uint8Array(ad); if (ad.length < 37) throw new Error('authData too short');
    const out = { rpIdHash: ad.slice(0, 32), flags: ad[32], count: ((ad[33] << 24) >>> 0) + (ad[34] << 16) + (ad[35] << 8) + ad[36] };
    if (out.flags & 0x40) { const n = (ad[53] << 8) | ad[54]; out.credId = ad.slice(55, 55 + n); const c = cbor(ad.slice(55 + n)); out.cose = c.v; }
    return out; }
  function coseJwk(m) { const kty = m.get(1), alg = m.get(3);
    if (kty === 2 && alg === -7) return { alg: -7, jwk: { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)), ext: true } };
    if (kty === 3 && alg === -257) return { alg: -257, jwk: { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)), alg: 'RS256', ext: true } };
    throw new Error('This passkey type is not supported'); }
  function derToRaw(sig) { sig = new Uint8Array(sig); if (sig[0] !== 0x30) return sig; let p = 2; if (sig[1] & 0x80) p = 2 + (sig[1] & 0x7f);
    const part = () => { if (sig[p] !== 0x02) throw new Error('bad sig'); const n = sig[p + 1]; let v = sig.slice(p + 2, p + 2 + n); p += 2 + n; while (v.length > 32 && v[0] === 0) v = v.slice(1); const o = new Uint8Array(32); o.set(v, 32 - v.length); return o; };
    const r = part(), s = part(); const out = new Uint8Array(64); out.set(r); out.set(s, 32); return out; }
  function client(cdj, type, challenge, origin) { const c = JSON.parse(new TextDecoder().decode(unb64u(cdj)));
    if (c.type !== type) throw new Error('Wrong passkey step'); if (c.challenge !== challenge) throw new Error('This passkey request has expired – try again');
    if (c.origin !== origin) throw new Error('Passkey made for a different website'); return c; }
  /** Check a new passkey. Returns { id, jwk, alg } to store. */
  async function verifyRegistration(cred, challenge, origin, rpId) {
    client(cred.response.clientDataJSON, 'webauthn.create', challenge, origin);
    const att = cbor(unb64u(cred.response.attestationObject)).v; const ad = authData(att.get('authData'));
    if (!eq(ad.rpIdHash, await sha(te.encode(rpId)))) throw new Error('Passkey made for a different website');
    if (!(ad.flags & 1)) throw new Error('The passkey was not confirmed on the device');
    if (!ad.credId || !ad.cose) throw new Error('No passkey was returned');
    const k = coseJwk(ad.cose); return { id: b64u(ad.credId), jwk: k.jwk, alg: k.alg };
  }
  /** Check a sign-in with a stored passkey { jwk, alg }. Throws if it is not valid. */
  async function verifyAssertion(cred, stored, challenge, origin, rpId) {
    const cdBytes = unb64u(cred.response.clientDataJSON); client(cred.response.clientDataJSON, 'webauthn.get', challenge, origin);
    const adBytes = unb64u(cred.response.authenticatorData); const ad = authData(adBytes);
    if (!eq(ad.rpIdHash, await sha(te.encode(rpId)))) throw new Error('Passkey made for a different website');
    if (!(ad.flags & 1)) throw new Error('The passkey was not confirmed on the device');
    const data = new Uint8Array(adBytes.length + 32); data.set(adBytes); data.set(await sha(cdBytes), adBytes.length);
    const sig = unb64u(cred.response.signature); let ok;
    if (stored.alg === -7) { const key = await crypto.subtle.importKey('jwk', stored.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(sig), data); }
    else { const key = await crypto.subtle.importKey('jwk', stored.jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']); ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data); }
    if (!ok) throw new Error('Passkey check failed');
    return true;
  }
  const site = req => { const u = new URL(req.url); return { origin: u.origin, rpId: u.hostname }; };
  return { b64u, unb64u, rand, verifyRegistration, verifyAssertion, site };
})();

/* Role doors: /signin/owner, /signin/admin, /signin/manager, /signin/operative (members) – each only lets in its own logins. */
const DOORS = { owner: ['owner'], admin: ['admin'], manager: ['member'], operative: ['crew', 'viewer'] };
const DOOR_NAMES = { owner: 'owner', admin: 'administrators', manager: 'managers', operative: 'members' };
const DOOR_BTN = { owner: 'Owner', admin: 'Administration', member: 'Management', crew: 'Members', viewer: 'Members' };
const doorBlock = (door, u) => (door && DOORS[door] && u && !DOORS[door].includes(u.level)) ? 'Your password is right, but this is the ' + DOOR_NAMES[door] + ' sign-in page. Your login is ' + (/^[AEIOU]/.test(LEVEL_NAMES[u.level] || '') ? 'an ' : 'a ') + (LEVEL_NAMES[u.level] || 'different') + ' login – go back and tap “' + (DOOR_BTN[u.level] || 'Sign in') + '”, or open the main address without /signin.' : null;
const LEVELS = { owner: 5, admin: 4, member: 3, crew: 2, viewer: 1 };
const LEVEL_NAMES = { owner: 'Owner', admin: 'Administrator', member: 'Manager', crew: 'Member', viewer: 'Guest' };
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; };
const J = (code, obj, hdr) => { const h = new Headers({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); for (const [k, v] of Object.entries(hdr || {})) (Array.isArray(v) ? v : [v]).forEach(x => h.append(k, x)); return new Response(JSON.stringify(obj), { status: code, headers: h }); };
let SCHEMA = false;
async function schema(db) { if (SCHEMA) return; await db.batch([
  db.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)'),
  db.prepare('CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, data TEXT, updated INTEGER, deleted INTEGER DEFAULT 0)'),
  db.prepare('CREATE INDEX IF NOT EXISTS docs_up ON docs(updated)'),
  db.prepare('CREATE TABLE IF NOT EXISTS blobs (id TEXT, idx INTEGER, data BLOB, PRIMARY KEY(id, idx))'),
  db.prepare('CREATE TABLE IF NOT EXISTS blobmeta (id TEXT PRIMARY KEY, type TEXT, size INTEGER, parts INTEGER, by TEXT, at INTEGER)')]); SCHEMA = true; }
async function loadAuth(db) { const r = await db.prepare("SELECT v FROM kv WHERE k='auth'").first(); const a = r ? JSON.parse(r.v) : {}; a.users = a.users || {}; a.sessions = a.sessions || {}; a.audit = a.audit || []; a.removed = a.removed || {}; a.fails = a.fails || {}; return a; }
async function saveAuth(db, a) { const now = Date.now(); for (const [k, s] of Object.entries(a.sessions)) if (s.exp < now) delete a.sessions[k]; for (const [k, f] of Object.entries(a.fails)) if (now - f.at > 3600e3) delete a.fails[k]; a.audit = a.audit.slice(0, 1500); await db.prepare("INSERT INTO kv (k, v) VALUES ('auth', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(JSON.stringify(a)).run(); }
const POL = A => Object.assign({ minLen: 8, mfaAdmins: false, mfaAll: false, devApprove: false, ipAllow: [], sessionDays: 30, idleMins: 0, lockN: 8, lockMins: 15, pwDays: 0, pwHistory: 0, hours: { on: false, days: [1, 2, 3, 4, 5, 6], from: '06:00', to: '20:00' }, inactiveDays: 0, lockdown: false, maint: false, signup: true }, A.policy || {});
/* ---------- 🛡 access control (Dec 2026): working hours, start dates, lockdown, per-person projects & modules ---------- */
const DAYN = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const ukNow = () => { const p = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/London', weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(new Date()); const g = t => (p.find(x => x.type === t) || {}).value || ''; return { day: DAYN.indexOf(g('weekday')), hm: g('hour').replace(/^24/, '00') + ':' + g('minute'), date: new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/London' }).format(new Date()) }; };
const cleanHours = h => { h = h || {}; const t = v => /^([01]\d|2[0-3]):[0-5]\d$/.test(v || '') ? v : null; return { on: !!h.on, days: (Array.isArray(h.days) ? h.days : []).map(Number).filter(n => n >= 0 && n <= 6).filter((v, i, a) => a.indexOf(v) === i), from: t(h.from) || '06:00', to: t(h.to) || '20:00' }; };
const userHours = (A, u) => { const a = u.acc || {}; if (rank(u) >= 4 || a.anyHours) return null; const h = a.hours && a.hours.on ? a.hours : POL(A).hours; return h && h.on ? h : null; };
function hoursOK(A, u) { const h = userHours(A, u); if (!h) return true; const n = ukNow(); if (!(h.days || []).includes(n.day)) return false; return h.from <= h.to ? (n.hm >= h.from && n.hm <= h.to) : (n.hm >= h.from || n.hm <= h.to); }
function accessBlock(A, u) { if (!u) return 'Please sign in.'; if (POL(A).maint && rank(u) < 4) return 'UniVerse-OS is down for maintenance – it will be back shortly.'; if (POL(A).lockdown && u.level !== 'owner') return 'UniVerse-OS is locked by the owner for security – please try again later or speak to your manager.';
  const a = u.acc || {}; if (a.from && a.from > ukNow().date) return 'Your access starts on ' + a.from.split('-').reverse().join('/') + '.';
  if (!hoursOK(A, u)) { const h = userHours(A, u); return 'Sign-in is only allowed ' + (h.days.length === 7 ? 'every day' : h.days.slice().sort((x, y) => ((x + 6) % 7) - ((y + 6) % 7)).map(d => DAYN[d]).join(', ')) + ', ' + h.from + '–' + h.to + ' (UK time).'; } return null; }
/* Each person's data lives under data/users/<their id>/ – nobody else can read or change it. */
const ownPath = (me, p) => typeof p === 'string' && p.startsWith('data/users/' + me.id + '/');
const isLocked = (A, u) => { const f = A.fails && A.fails['u:' + u.id]; return !!(f && f.n >= POL(A).lockN && Date.now() - f.at < POL(A).lockMins * 60000); };
function sweepInactive(A) { const P = POL(A); const day = ukNow().date; if (!P.inactiveDays || A.sweptOn === day) return false; A.sweptOn = day; const lim = Date.now() - P.inactiveDays * 864e5; let n = 0;
  for (const u of Object.values(A.users)) if (u.status === 'active' && rank(u) < 4 && (u.lastLogin || u.createdAt || 0) < lim) { u.status = 'suspended'; u.autoSuspended = Date.now(); kill(A, u.id); audit(A, null, 'auto-suspended (not used for ' + P.inactiveDays + ' days)', u.name); n++; } return true; }
/* ---------- ✉️ 📱 account recovery by email and text message (Dec 2026) ----------
   Email: an email service key (RESEND_API_KEY + MAIL_FROM) or the company's connected Microsoft 365 / Google mailbox.
   Text: Twilio (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_FROM or TWILIO_MESSAGING_SERVICE_SID). */
const recPhone = p => { let s = String(p || '').replace(/[^\d+]/g, ''); if (/^07\d{9}$/.test(s)) s = '+44' + s.slice(1); else if (/^447\d{9}$/.test(s)) s = '+' + s; else if (/^00\d{8,15}$/.test(s)) s = '+' + s.slice(2); return /^\+\d{8,15}$/.test(s) ? s : ''; };
const recEmailOK = e => /^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(String(e || ''));
const recMask = (v, via) => { v = String(v || ''); if (via === 'sms') return v.slice(0, 3) + ' ••• ••' + v.slice(-3); const [a, b] = v.split('@'); return (a || '').slice(0, 1) + '•••' + (a || '').slice(-1) + '@' + (b || ''); };
const recReady = (env, A) => ({ email: !!((env.RESEND_API_KEY && env.MAIL_FROM) || (A.mailFrom && A.users[A.mailFrom.uid])), sms: !!(env.TWILIO_ACCOUNT_SID && env.TWILIO_AUTH_TOKEN && (env.TWILIO_FROM || env.TWILIO_MESSAGING_SERVICE_SID)) });
const recDest = (u, via) => { const r = u.rec || {}; if (via === 'sms') return r.phone || ''; return r.email || (recEmailOK(u.login) ? u.login : ''); };
async function recSendEmail(env, A, db, to, subject, html) {
  if (env.RESEND_API_KEY && env.MAIL_FROM) { const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_API_KEY, 'content-type': 'application/json' }, body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, html }) }); if (!r.ok) throw new Error('The email service said ' + r.status + ' – check RESEND_API_KEY and MAIL_FROM.'); return; }
  throw new Error('Email codes are not switched on yet.'); }
async function recSendSms(env, to, text) { if (!(env.TWILIO_ACCOUNT_SID && env.TWILIO_AUTH_TOKEN)) throw new Error('Text-message codes are not switched on yet.');
  const f = new URLSearchParams({ To: to, Body: text }); if (env.TWILIO_MESSAGING_SERVICE_SID) f.set('MessagingServiceSid', env.TWILIO_MESSAGING_SERVICE_SID); else f.set('From', env.TWILIO_FROM);
  const r = await fetch('https://api.twilio.com/2010-04-01/Accounts/' + encodeURIComponent(env.TWILIO_ACCOUNT_SID) + '/Messages.json', { method: 'POST', headers: { authorization: 'Basic ' + btoa(env.TWILIO_ACCOUNT_SID + ':' + env.TWILIO_AUTH_TOKEN), 'content-type': 'application/x-www-form-urlencoded' }, body: f });
  if (!r.ok) { let m = ''; try { m = (await r.json()).message || ''; } catch (e) {} throw new Error('The text-message service said ' + r.status + (m ? ' – ' + m : '')); } }
async function recSendCode(env, A, db, co, via, to, code, why) { const msg = why === 'verify' ? 'to confirm this ' + (via === 'sms' ? 'mobile number' : 'email address') : 'to reset your password';
  if (via === 'sms') return recSendSms(env, to, code + ' is your ' + co + ' UniVerse-OS code ' + msg + '. It expires in 10 minutes. Never share it.');
  return recSendEmail(env, A, db, to, code + ' – your UniVerse-OS code', `<div style="font-family:Arial,sans-serif;font-size:15px;color:#0f172a"><p>Your <b>${co.replace(/[<>&]/g, '')}</b> UniVerse-OS code ${msg} is:</p><p style="font-size:30px;font-weight:bold;letter-spacing:6px">${code}</p><p>It expires in 10 minutes. If you didn’t ask for it, ignore this email – your password has not been changed.</p><p style="color:#64748b;font-size:12px">Never share this code. UniVerse-OS staff will never ask for it.</p></div>`); }
const recCode = () => String(100000 + (new Uint32Array(rnd(4).buffer)[0] % 900000));
async function pwReused(A, u, pw) { const n = +POL(A).pwHistory || 0; if (!n) return false; if (await checkPw(u, pw)) return true; for (const h of (u.pwHist || []).slice(0, n - 1)) if (h && h.salt && (await hashPw(pw, h.salt)) === h.hash) return true; return false; }
async function hashPw(pw, salt) { const k = await crypto.subtle.importKey('raw', enc.encode(String(pw)), 'PBKDF2', false, ['deriveBits']); return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 10000 }, k, 256)); }
async function setPw(u, pw) { if (u.hash) u.pwHist = [{ salt: u.salt, hash: u.hash }].concat(u.pwHist || []).slice(0, 10); u.salt = hex(rnd(16)); u.hash = await hashPw(pw, u.salt); u.pwAt = Date.now(); }
async function checkPw(u, pw) { if (!u || !u.hash) return false; const h = await hashPw(pw, u.salt); if (h.length !== u.hash.length) return false; let x = 0; for (let i = 0; i < h.length; i++) x |= h.charCodeAt(i) ^ u.hash.charCodeAt(i); return x === 0; }
function genPw() { const A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz', D = '23456789'; const b = rnd(12); const g = i => A[b[i] % A.length]; return g(0) + g(1) + g(2) + D[b[3] % 8] + '-' + g(4) + g(5) + D[b[6] % 8] + g(7) + '-' + g(8) + D[b[9] % 8] + g(10) + g(11); }
const pwOK = (A, pw) => typeof pw === 'string' && pw.length >= Math.max(8, +POL(A).minLen || 8) && /[A-Za-z]/.test(pw) && /[0-9]/.test(pw);
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) { let bits = 0, val = 0, out = ''; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; }
function b32dec(s) { s = String(s).replace(/=+$/, '').toUpperCase(); let bits = 0, val = 0; const out = []; for (const c of s) { const i = B32.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); }
async function totpAt(secret, step) { const b = new ArrayBuffer(8); new DataView(b).setBigUint64(0, BigInt(step)); const k = await crypto.subtle.importKey('raw', b32dec(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']); const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, b)); const o = h[h.length - 1] & 15; const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]; return String(n % 1e6).padStart(6, '0'); }
async function totpOK(secret, code) { code = String(code || '').replace(/\s/g, ''); if (!/^\d{6}$/.test(code)) return false; const st = Math.floor(Date.now() / 30000); for (const d of [-1, 0, 1]) if (await totpAt(secret, st + d) === code) return true; return false; }
const tokHash = async t => hex(await crypto.subtle.digest('SHA-256', enc.encode(t)));
const cookies = req => { const o = {}; (req.headers.get('cookie') || '').split(';').forEach(c => { const i = c.indexOf('='); if (i > 0) o[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim()); }); return o; };
const setCookie = (t, age) => ({ 'set-cookie': `uv_s=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}` });
const ipOf = req => req.headers.get('cf-connecting-ip') || '';
function ipAllowed(A, u, addr) { const L = POL(A).ipAllow.filter(Boolean); if (!L.length || (u && u.level === 'owner')) return true; return L.some(p => addr === p || (p.endsWith('*') ? addr.startsWith(p.slice(0, -1)) : addr.startsWith(p.endsWith('.') ? p : p + (p.split('.').length < 4 ? '.' : '')))); }
const activeOK = u => u.status === 'active' && !(u.until && u.until < new Date().toISOString().slice(0, 10));
const rank = u => LEVELS[u && u.level] || 0;
const loginKey = s => String(s || '').trim().toLowerCase();
const findLogin = (A, l) => { l = loginKey(l); return Object.values(A.users).find(u => u.login === l) || null; };
const pub = (A, u) => ({ id: u.id, login: u.login, name: u.name, level: u.level, levelName: LEVEL_NAMES[u.level], status: u.status, until: u.until || '', org: u.org || '', orgType: u.orgType || '', dept: u.dept || '', job: u.job || '', phone: u.phone || '', depts: u.depts || [], tier: u.tier || '', duty: u.duty || '', rec: { email: (u.rec || {}).email || '', phone: (u.rec || {}).phone || '', emailOK: !!(u.rec || {}).emailOK, phoneOK: !!(u.rec || {}).phoneOK }, mustChange: !!u.mustChange, mfa: !!u.mfa, mustMfa: !!((POL(A).mfaAll || (POL(A).mfaAdmins && LEVELS[u.level] >= 4)) && !u.mfa), createdAt: u.createdAt, lastLogin: u.lastLogin || null, acc: u.acc || {}, locked: isLocked(A, u), pwAt: u.pwAt || u.createdAt || null, autoSuspended: u.autoSuspended || null, devices: Object.values(u.devices || {}).filter(d => d.ok).length, backupLeft: (u.backup || []).length, passkeys: (u.passkeys || []).map(k => ({ id: k.id, name: k.name, at: k.at, used: k.used || null })) });
function audit(A, by, action, who, detail) { A.audit.unshift({ at: Date.now(), by: by ? (by.name || by.login) : 'System', action, who: who || '', detail: detail || '' }); }
function canManage(me, target, level) { if (rank(me) < 4) return 'Only administrators can manage logins.'; if (target && target.level === 'owner' && me.id !== target.id) return 'The owner’s login can only be changed by the owner.'; if (level === 'owner') return 'There is only one owner.'; if ((level === 'admin' || (target && target.level === 'admin')) && me.level !== 'owner') return 'Only the owner can create or change administrators.'; return null; }
function cleanProfile(d) { const s = (v, n) => String(v || '').trim().slice(0, n); const L = v => (Array.isArray(v) ? v : String(v || '').split(/\s*[;|]\s*/)).map(x => s(x, 60)).filter(Boolean).filter((x, i, a) => a.indexOf(x) === i).slice(0, 20); return { name: s(d.name, 80), org: s(d.org, 120), orgType: s(d.orgType, 30), dept: s(d.dept, 80), job: s(d.job, 80), phone: s(d.phone, 40), until: /^\d{4}-\d{2}-\d{2}$/.test(d.until || '') ? d.until : '', depts: L(d.depts), tier: s(d.tier, 40), duty: s(d.duty, 40) }; }
const kill = (A, uid) => { for (const k of Object.keys(A.sessions)) if (A.sessions[k].uid === uid) delete A.sessions[k]; };
const PATH_RE = /^[A-Za-z0-9_\-.@]+(\/[A-Za-z0-9_\-.@]+)*$/;
const validDoc = p => typeof p === 'string' && p.length < 400 && PATH_RE.test(p) && p.split('/').length % 2 === 0 && !p.split('/').some(s => s === '..' || s === '.');
async function company(db) { return { company: 'UniVerse-OS', logo: '' }; }
async function body(req, max) { const t = await req.text(); if (t.length > max) throw Object.assign(new Error('too large'), { code: 413 }); return t ? JSON.parse(t) : {}; }
async function putDoc(db, p, d) { await db.prepare('INSERT INTO docs (path, data, updated, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(path) DO UPDATE SET data = excluded.data, updated = excluded.updated, deleted = 0').bind(p, JSON.stringify(d), Date.now()).run(); }

const FAILK = ['fail', 'mfafail'];
function secLog(A, kind, u, req, detail, login) { A.sec = A.sec || []; A.sec.unshift({ at: Date.now(), kind, uid: u ? u.id : '', who: u ? (u.name || u.login) : String(login || '').slice(0, 80), ip: req ? ipOf(req) : '', ua: req ? String(req.headers.get('user-agent') || '').slice(0, 160) : '', detail: detail || '' }); A.sec = A.sec.slice(0, 800); }
function threats(A) { const D = 864e5; const ev = (A.sec || []).filter(e => e.at > Date.now() - D); const by = k => { const m = {}; ev.filter(e => FAILK.includes(e.kind)).forEach(e => { const v = e[k] || '?'; m[v] = (m[v] || 0) + 1; }); return m; };
  const L = []; Object.entries(by('who')).forEach(([w, n]) => { if (n >= 5) L.push({ level: n >= 10 ? 'high' : 'medium', text: n + ' failed sign-ins for ' + w + ' in 24 hours' }); });
  Object.entries(by('ip')).forEach(([a, n]) => { if (n >= 8) L.push({ level: n >= 20 ? 'high' : 'medium', text: n + ' failed sign-ins from address ' + a + ' in 24 hours' }); });
  const lk = ev.filter(e => e.kind === 'locked').length; if (lk) L.push({ level: 'high', text: lk + ' lock-out(s) after repeated wrong attempts' });
  const ipb = ev.filter(e => e.kind === 'ipblock').length; if (ipb) L.push({ level: 'medium', text: ipb + ' sign-in attempt(s) from blocked locations' });
  const dp = ev.filter(e => e.kind === 'devpending').length; if (dp) L.push({ level: 'low', text: dp + ' new device(s) asked for approval' });
  const newIp = {}; ev.filter(e => e.kind === 'login' && e.uid).forEach(e => { const old = (A.sec || []).filter(x => x.kind === 'login' && x.uid === e.uid && x.at < Date.now() - D); if (old.length && !old.some(x => x.ip === e.ip)) newIp[e.who + ' from ' + e.ip] = 1; });
  Object.keys(newIp).slice(0, 20).forEach(k => L.push({ level: 'low', text: 'Sign-in from a new address: ' + k }));
  return { alerts: L, last24: { logins: ev.filter(e => e.kind === 'login').length, failed: ev.filter(e => FAILK.includes(e.kind)).length, blocked: ev.filter(e => ['ipblock', 'locked', 'devpending'].includes(e.kind)).length } }; }
const devOf = req => { const c = cookies(req).uv_d; return c && /^[a-f0-9]{24}$/.test(c) ? c : hex(rnd(12)); };
const devCookie = did => `uv_d=${did}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${5 * 365 * 86400}`;
function devName(ua) { ua = String(ua || ''); const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows PC' : /Mac OS/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Device'; const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : ''; return os + (br ? ' · ' + br : ''); }
async function kvGet(db, k, def) { const r = await db.prepare('SELECT v FROM kv WHERE k = ?').bind(k).first(); return r ? JSON.parse(r.v) : def; }
async function kvSet(db, k, v) { await db.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, JSON.stringify(v)).run(); }
async function getDoc(db, p) { const r = await db.prepare('SELECT data FROM docs WHERE path = ? AND deleted = 0').bind(p).first(); return r ? JSON.parse(r.data) : null; }
async function sha(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(String(s)))); }
/* 🌍 Translation engine (Dec 2026). Short buttons and menu words go to the AI (Claude etc.), which knows they are app
   words; longer sentences go to DeepL. Each engine covers for the other, and every translation is saved in the database,
   so each phrase is translated only once – for everyone. Needs ANTHROPIC_API_KEY and/or DEEPL_API_KEY. */
const DL_MAP = { en: 'EN-GB', pt: 'PT-PT', 'pt-BR': 'PT-BR', zh: 'ZH-HANS', 'zh-CN': 'ZH-HANS', 'zh-TW': 'ZH-HANT', no: 'NB', nb: 'NB', 'fr-CA': 'FR-CA', 'sr-Latn': 'SR', me: 'SR', ku: 'KMR', 'es-419': 'ES-419', 'sq-XK': 'SQ' };
const DL_OK = new Set('ACE AF AN AR AS AY AZ BA BE BG BHO BN BR BS CA CEB CKB CS CY DA DE EL EO ES ET EU FA FI FR GA GL GN GOM GU HA HE HI HR HT HU HY ID IG IS IT JA JV KA KK KMR KO KY LA LB LMO LN LT LV MAI MG MI MK ML MN MR MS MT MY NB NE NL OC OM PA PAG PAM PL PRS PS QU RO RU SA SCN SK SL SQ SR ST SU SV SW TA TE TG TH TK TL TN TR TS TT UK UR UZ VI WO XH YI YUE ZU'.split(' '));
const dlCode = lang => DL_MAP[lang] || (DL_OK.has(String(lang).split('-')[0].toUpperCase()) ? String(lang).split('-')[0].toUpperCase() : null);
async function deeplTr(env, lang, texts, about) { const tl = dlCode(lang); if (!env.DEEPL_API_KEY || !tl || !texts.length) return {};
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\{(\d+)\}/g, '<x>{$1}</x>').replace(/\b(Construction-OS|UniVerse-OS|Digital-OS|UniVerse AI|UniVerse)(™)?/g, '<x>$1$2</x>');
  const un = s => s.replace(/<x>([^<]*)<\/x>/g, '$1').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  const tb = String(env.DEEPL_TEST_BASE || ''); const host = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(tb) ? tb : /:fx$/.test(env.DEEPL_API_KEY) ? 'https://api-free.deepl.com' : 'https://api.deepl.com';
  const r = await fetch(host + '/v2/translate', { method: 'POST', headers: { authorization: 'DeepL-Auth-Key ' + env.DEEPL_API_KEY, 'content-type': 'application/json' }, body: JSON.stringify({ text: texts.map(esc), target_lang: tl, source_lang: 'EN', context: about, tag_handling: 'xml', ignore_tags: ['x'], preserve_formatting: true }) });
  if (!r.ok) throw new Error('DeepL ' + r.status); const j = await r.json(); const out = {}; (j.translations || []).forEach((t, i) => { if (t && typeof t.text === 'string' && t.text.trim()) out[texts[i]] = un(t.text); }); return out; }
const looseObj = t => { const s = String(t || ''); const a = s.indexOf('{'), b = s.lastIndexOf('}'); if (a < 0 || b < a) return {}; try { const o = JSON.parse(s.slice(a, b + 1)); return o && typeof o === 'object' ? o : {}; } catch (e) { return {}; } };
/* ---------- 🎬 Cloudinary media (secret CLOUDINARY_URL = cloudinary://key:secret@cloud) – each member's own folder ---------- */
function cldCfg(env) { const m = /^cloudinary:\/\/([^:]+):([^@]+)@([a-z0-9_-]+)/i.exec(String(env.CLOUDINARY_URL || '')); return m ? { key: m[1], secret: m[2], cloud: m[3] } : null; }
async function cldSign(params, secret) { const str = Object.keys(params).filter(k => params[k] !== '' && params[k] != null).sort().map(k => k + '=' + params[k]).join('&') + secret;
  const h = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str)); return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, '0')).join(''); }
async function mediaRoute(r, req, env, db, me) { const C = cldCfg(env);
  await db.prepare('CREATE TABLE IF NOT EXISTS media (id TEXT PRIMARY KEY, uid TEXT NOT NULL, pid TEXT NOT NULL, kind TEXT, name TEXT, bytes INTEGER, w INTEGER, h INTEGER, dur REAL, at INTEGER)').run();
  const folder = 'universe-os/users/' + me.id;
  if (r === 'media/config') return J(200, { on: !!C, cloud: C ? C.cloud : '', maxVideo: 104857600, maxImage: 10485760 });
  if (!C) return J(503, { error: 'Cloud video isn’t switched on yet – videos stay on this device.', code: 'media_off' });
  if (r === 'media/sign' && req.method === 'POST') { const d = await body(req, 2e3); const kind = d.kind === 'image' ? 'image' : 'video';
    const n = await db.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM media WHERE uid = ?').bind(me.id).first();
    if (n.n >= 300 || n.b >= 2e9) return J(413, { error: 'Your channel is full – delete some videos first.' });
    const params = { allowed_formats: kind === 'video' ? 'mp4,mov,webm,m4v,3gp,mkv' : 'jpg,jpeg,png,webp,heic,gif', folder, timestamp: Math.floor(Date.now() / 1000) };
    return J(200, { cloud: C.cloud, api_key: C.key, kind, params, signature: await cldSign(params, C.secret) }); }
  if (r === 'media/save' && req.method === 'POST') { const d = await body(req, 4e3); const pid = String(d.public_id || '');
    if (!pid.startsWith(folder + '/') || pid.length > 200 || /[^a-zA-Z0-9_\/-]/.test(pid)) return J(400, { error: 'Not your upload' });
    const id = 'm' + crypto.randomUUID().replace(/-/g, '').slice(0, 14); const num = x => (Number.isFinite(+x) ? +x : 0);
    await db.prepare('INSERT INTO media (id, uid, pid, kind, name, bytes, w, h, dur, at) VALUES (?,?,?,?,?,?,?,?,?,?)').bind(id, me.id, pid, d.kind === 'image' ? 'image' : 'video', String(d.name || 'Video').slice(0, 120), num(d.bytes), num(d.width), num(d.height), num(d.duration), Date.now()).run();
    return J(200, { id }); }
  if (r === 'media/list') { const q = await db.prepare('SELECT id, pid, kind, name, bytes, w, h, dur, at FROM media WHERE uid = ? ORDER BY at DESC LIMIT 300').bind(me.id).all();
    return J(200, { cloud: C.cloud, items: q.results || [] }); }
  if (r === 'media/delete' && req.method === 'POST') { const d = await body(req, 1e3); const row = await db.prepare('SELECT pid, kind FROM media WHERE id = ? AND uid = ?').bind(String(d.id || ''), me.id).first();
    if (!row) return J(404, { error: 'Not found' });
    const params = { public_id: row.pid, invalidate: 'true', timestamp: Math.floor(Date.now() / 1000) }; const f = new FormData();
    for (const [k, v] of Object.entries(params)) f.append(k, String(v)); f.append('api_key', C.key); f.append('signature', await cldSign(params, C.secret));
    try { await fetch('https://api.cloudinary.com/v1_1/' + C.cloud + '/' + row.kind + '/destroy', { method: 'POST', body: f }); } catch (e) {}
    await db.prepare('DELETE FROM media WHERE id = ? AND uid = ?').bind(String(d.id), me.id).run(); return J(200, { ok: true }); }
  return J(404, { error: 'Not found' }); }
async function trRoute(req, env, db, me, about, aiPrompt, aiAsk, aiOn) {
  const d = await body(req, 3e5); const lang = String(d.lang || '').slice(0, 12); const name = String(d.name || lang).replace(/[^\p{L}\p{M} ()'-]/gu, '').slice(0, 60) || lang;
  if (!/^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,4})?$/.test(lang) || lang === 'en') return J(400, { error: 'Choose a language' });
  const strs = [...new Set((Array.isArray(d.strings) ? d.strings : []).map(s => String(s).slice(0, 400)).filter(s => /[A-Za-z]{2,}/.test(s)))].slice(0, 90);
  await db.prepare('CREATE TABLE IF NOT EXISTS tr (lang TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, by TEXT, at INTEGER, PRIMARY KEY (lang, src))').run();
  const have = {}; if (strs.length) { const R = await db.prepare('SELECT src, dst FROM tr WHERE lang = ? AND src IN (' + strs.map(() => '?').join(',') + ')').bind(lang, ...strs).all(); for (const x of R.results) have[x.src] = x.dst; }
  const miss = strs.filter(s => !(s in have)); const dl = !!(env.DEEPL_API_KEY && dlCode(lang));
  if (!miss.length) return J(200, { dict: have, by: { saved: strs.length } });
  if (!aiOn && !dl) return J(404, { error: 'Translation isn’t switched on yet – add an AI key or a DeepL key in Cloudflare.', dict: have });
  const short = s => s.trim().split(/\s+/).length <= 3; let toAi = miss.filter(s => aiOn && (short(s) || !dl)); let toDl = miss.filter(s => !toAi.includes(s));
  const got = {}, by = { saved: strs.length - miss.length, ai: 0, deepl: 0 };
  if (toDl.length) { try { const o = await deeplTr(env, lang, toDl, about); Object.assign(got, o); by.deepl = Object.keys(o).length; } catch (e) {} const left = toDl.filter(s => !(s in got)); if (aiOn) toAi = toAi.concat(left); }
  if (toAi.length) { let o = {}; try { o = looseObj(await aiAsk(aiPrompt(name, toAi))); } catch (e) {} for (const s of toAi) if (typeof o[s] === 'string' && o[s].trim()) { got[s] = o[s]; by.ai++; }
    const left = toAi.filter(s => !(s in got)); if (left.length && dl) { try { const o2 = await deeplTr(env, lang, left, about); Object.assign(got, o2); by.deepl += Object.keys(o2).length; } catch (e) {} } }
  const ent = Object.entries(got); for (let i = 0; i < ent.length; i += 40) await db.batch(ent.slice(i, i + 40).map(([s, t]) => db.prepare('INSERT OR REPLACE INTO tr (lang, src, dst, by, at) VALUES (?, ?, ?, ?, ?)').bind(lang, s, String(t).slice(0, 800), toAi.includes(s) && !toDl.includes(s) ? 'ai' : 'deepl', Date.now())));
  return J(200, { dict: Object.assign(have, got), by }); }
/* Cloudflare's own AI (Workers AI) – no key needed, free daily allowance. Used when no Claude key is set. */
async function waiAsk(env, prompt) { if (!env.AI || !env.AI.run) throw new Error('No AI');
  for (const model of ['@cf/meta/llama-3.3-70b-instruct-fp8-fast', '@cf/zai-org/glm-4.7-flash']) { try {
    const r = await env.AI.run(model, { messages: [{ role: 'system', content: 'You are a professional software localisation translator. Reply with the JSON object only.' }, { role: 'user', content: prompt }], max_tokens: 4096 });
    const t = r && (typeof r.response === 'string' ? r.response : r.response ? JSON.stringify(r.response) : (r.choices && r.choices[0] && r.choices[0].message && r.choices[0].message.content) || ''); if (t) return t; } catch (e) {} }
  throw new Error('AI busy'); }
/* signed-in admin routes */
async function adminApi(req, env, ctx, url, parts, A, me, save) { const db = env.DB; const r = parts[1];
  if (r === 'security' && req.method === 'GET') { if (rank(me) < 4) return J(403, { error: 'Only administrators can see this.' }); return J(200, Object.assign({ events: (A.sec || []).slice(0, 400) }, threats(A))); }
  if (r === 'devices') { if (rank(me) < 4) return J(403, { error: 'Only administrators can manage devices.' });
    if (req.method === 'GET') return J(200, { devices: Object.values(A.users).flatMap(u => Object.entries(u.devices || {}).map(([id, d]) => ({ id, uid: u.id, who: u.name || u.login, name: d.name, ip: d.ip, at: d.at, first: d.first, ok: !!d.ok, pending: !!d.pending }))).sort((a, b) => (b.pending - a.pending) || (b.at - a.at)) });
    if (req.method !== 'POST') return J(405, { error: 'Not allowed' }); const u = A.users[parts[2]]; const dv = u && u.devices && u.devices[parts[3]]; if (!dv) return J(404, { error: 'Device not found.' });
    const drop = () => { for (const k of Object.keys(A.sessions)) if (A.sessions[k].uid === u.id && A.sessions[k].did === parts[3]) delete A.sessions[k]; };
    if (parts[4] === 'approve') { dv.ok = true; dv.pending = false; audit(A, me, 'approved a device for', u.name, dv.name); } else if (parts[4] === 'block') { dv.ok = false; dv.pending = false; drop(); audit(A, me, 'blocked a device for', u.name, dv.name); } else if (parts[4] === 'remove') { delete u.devices[parts[3]]; drop(); audit(A, me, 'removed a device for', u.name, dv.name); } else return J(404, { error: 'Not found' });
    await save(); return J(200, { ok: true }); }
  return null; }

async function api(req, env, url, parts, ctx) {
  const db = env.DB; if (!db) return J(500, { error: 'The database is not connected yet – in Cloudflare add a D1 binding named DB to this project (Settings → Bindings), then deploy again.' });
  await schema(db); const r = parts[1]; const A = await loadAuth(db); let dirty = false; const save = async () => { await saveAuth(db, A); };
  if (r === 'status') return J(200, Object.assign({ setup: !Object.keys(A.users).length, needCode: true, ai: !!env.ANTHROPIC_API_KEY || !!(env.AI && env.AI.run), edition: 'cloudflare', recovery: recReady(env, A), signup: POL(A).signup !== false && !POL(A).maint && !POL(A).lockdown }, await company(db)));
  if (r === 'setup' && req.method === 'POST') { if (Object.keys(A.users).length) return J(403, { error: 'Already set up.' }); const d = await body(req, 1e5);
    { const c = String(d.code || '').trim().toUpperCase(); const okC = (env.SETUP_CODE && c === String(env.SETUP_CODE).trim().toUpperCase()) || (await tokHash(c)) === SETUP_HASH || (c && (await tokHash(c)) === await kvGet(db, 'setup_hash', null)); if (!okC) return J(403, { error: 'Enter the private set-up code you were given.' }); }
    const login = loginKey(d.login); if (!/^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(login)) return J(400, { error: 'Enter your email address.' }); if (!pwOK(A, d.password)) return J(400, { error: 'Password: at least 8 characters with letters and a number.' });
    const u = Object.assign({ id: 'u' + hex(rnd(6)), login, level: 'owner', status: 'active', mustChange: false, createdAt: Date.now(), lastLogin: Date.now() }, cleanProfile(d)); if (!u.name) u.name = login; await setPw(u, d.password); A.users[u.id] = u;
    if (d.company) { const cur = await db.prepare("SELECT data FROM docs WHERE path='config/main'").first(); await putDoc(db, 'config/main', Object.assign(cur ? JSON.parse(cur.data) : {}, { company: String(d.company).slice(0, 120) })); }
    const t = hex(rnd(32)); A.sessions[await tokHash(t)] = { uid: u.id, exp: Date.now() + 30 * 864e5 }; audit(A, u, 'set up UniVerse-OS', u.name); await save(); return J(200, { me: pub(A, u) }, setCookie(t, 30 * 86400)); }
  const openSession = async (u, how) => { const now = Date.now(); { const ab = accessBlock(A, u); if (ab) { secLog(A, 'fail', u, req, 'outside allowed access (' + how + ')'); await save(); return J(403, { error: ab, code: 'access_block' }); } } const did = devOf(req); u.devices = u.devices || {}; const ua = String(req.headers.get('user-agent') || '').slice(0, 200); u.devices[did] = Object.assign(u.devices[did] || { first: now }, { ok: true, pending: false, ua, name: devName(ua), ip: ipOf(req), at: now });
    for (const k of Object.keys(A.fails)) if (k === 'u:' + u.id || k.startsWith('u:' + u.id + '@')) delete A.fails[k]; u.lastLogin = now; if (POL(A).pwDays && u.pwAt && now - u.pwAt > POL(A).pwDays * 864e5) u.mustChange = true; const t = hex(rnd(32)); A.sessions[await tokHash(t)] = { uid: u.id, did, at: now, seen: now, exp: now + (POL(A).sessionDays || 30) * 864e5, qrAt: how === 'QR code' ? now : undefined }; secLog(A, 'login', u, req, devName(ua) + ' (' + how + ')'); await save();
    return J(200, { me: pub(A, u) }, { 'set-cookie': [setCookie(t, 30 * 86400)['set-cookie'], devCookie(did)] }); };
  /* ---------- open sign-up: new people join as Members (the owner can switch this off) ---------- */
  if (r === 'signup' && req.method === 'POST') { const d = await body(req, 1e5); const P = POL(A); const ip = ipOf(req);
    if (!Object.keys(A.users).length) return J(400, { error: 'UniVerse-OS isn’t set up yet.' });
    if (P.signup === false) return J(403, { error: 'New accounts are switched off at the moment – ask the owner for an invitation.' });
    if (P.maint || P.lockdown) return J(403, { error: 'UniVerse-OS is closed for maintenance – please try again shortly.' });
    const fk = 'su:' + ip; const f = A.fails[fk] || { n: 0, at: 0 }; if (f.n >= 5 && Date.now() - f.at < 3600e3) return J(429, { error: 'Too many new accounts from this network – try again in an hour.' });
    const login = loginKey(d.login); if (!recEmailOK(login)) return J(400, { error: 'Enter your email address.' }); if (findLogin(A, login)) return J(409, { error: 'There is already an account for ' + login + ' – sign in, or use Forgot password.' });
    const p = cleanProfile(d); if (!p.name) return J(400, { error: 'Enter your name.' }); if (!pwOK(A, d.password)) return J(400, { error: 'Password: at least ' + Math.max(8, +P.minLen || 8) + ' characters with letters and a number.' });
    if (!ipAllowed(A, null, ip)) return J(403, { error: 'New accounts can’t be made from this location.' });
    const u = Object.assign({ id: 'u' + hex(rnd(6)), login, level: 'crew', status: 'active', mustChange: false, createdAt: Date.now(), selfSignup: true }, p); await setPw(u, d.password); A.users[u.id] = u;
    A.fails[fk] = { n: (Date.now() - f.at < 3600e3 ? f.n : 0) + 1, at: Date.now() }; audit(A, u, 'joined UniVerse-OS', u.name); secLog(A, 'signup', u, req, 'new account');
    return openSession(u, 'new account'); }
  /* ---------- Face ID / fingerprint sign-in (passkeys) ---------- */
  if (r === 'passkey' && (parts[2] === 'login-start' || parts[2] === 'login-finish') && req.method === 'POST') { const d = await body(req, 2e4); A.pkc = A.pkc || {}; const now = Date.now(); for (const [k, q] of Object.entries(A.pkc)) if (now - q.at > 5 * 60000) delete A.pkc[k]; const { origin, rpId } = PK.site(req);
    if (parts[2] === 'login-start') { if (Object.keys(A.pkc).length > 300) return J(429, { error: 'Busy – try again in a minute.' }); const id = hex(rnd(9)), ch = PK.rand(32); A.pkc[id] = { ch, at: now }; await save(); return J(200, { id, options: { challenge: ch, rpId, timeout: 120000, userVerification: 'required' } }); }
    const q = A.pkc[String(d.id || '')]; delete A.pkc[String(d.id || '')]; if (!q || !d.cred || !d.cred.id) { await save(); return J(400, { error: 'This request has expired – try again.' }); }
    const u = Object.values(A.users).find(x => (x.passkeys || []).some(k => k.id === d.cred.id)); if (!u) { await save(); return J(401, { error: 'This passkey isn’t linked to any login here. Sign in with your password, then add Face ID / fingerprint in My account.' }); }
    const k = u.passkeys.find(x => x.id === d.cred.id); try { await PK.verifyAssertion(d.cred, k, q.ch, origin, rpId); } catch (e) { secLog(A, 'fail', u, req, 'passkey: ' + e.message); await save(); return J(401, { error: e.message }); }
    if (u.status !== 'active') { await save(); return J(403, { error: 'Your login is suspended – please speak to your administrator.' }); } if (!activeOK(u)) { await save(); return J(403, { error: 'Your access has ended – please speak to your administrator.' }); }
    { const db2 = doorBlock(d.door, u); if (db2) { await save(); return J(403, { error: db2, code: 'wrong_door' }); } }
    k.used = now; return openSession(u, 'Face ID / fingerprint'); }
  /* ---------- sign in with a QR code approved on a device that is already signed in ---------- */
  if (r === 'qr' && parts[2] !== 'approve' && req.method === 'POST') { const d = await body(req, 1e4); A.qr = A.qr || {}; const now = Date.now(); for (const [k, q] of Object.entries(A.qr)) if (now - q.at > 6 * 60000) delete A.qr[k];
    if (parts[2] === 'start') { if (Object.keys(A.qr).length > 200) return J(429, { error: 'Too many waiting – try again in a few minutes.' }); const id = hex(rnd(9)), sec = hex(rnd(24)); A.qr[id] = { sh: await tokHash(sec), at: now, ua: devName(String(req.headers.get('user-agent') || '')), ip: ipOf(req) }; await save(); return J(200, { id, secret: sec, ttl: 300 }); }
    if (parts[2] === 'poll') { const q = A.qr[String(d.id || '')]; if (!q || q.sh !== await tokHash(String(d.secret || ''))) return J(410, { error: 'This QR code has expired – make a new one.' });
      if (!q.uid) return J(200, { wait: true }); const u = A.users[q.uid]; delete A.qr[d.id]; if (!u || u.status !== 'active' || !activeOK(u)) { await save(); return J(403, { error: 'This login cannot be used.' }); }
      { const db2 = doorBlock(d.door, u); if (db2) { await save(); return J(403, { error: db2, code: 'wrong_door' }); } }
      return openSession(u, 'QR code'); }
    return J(404, { error: 'Not found' }); }
  /* ---------- forgot password: owner recovery key, or a code from the person's authenticator app ---------- */
  if (r === 'recover' && parts[2] === 'send' && req.method === 'POST') { const d = await body(req, 1e4); const via = d.via === 'sms' ? 'sms' : 'email'; const ip = ipOf(req); const fk = 'rsip:' + ip; const f = A.fails[fk] || { n: 0, at: 0 };
    if (!recReady(env, A)[via]) return J(400, { error: via === 'sms' ? 'Text-message codes aren’t switched on yet – use another way, or ask your administrator.' : 'Email codes aren’t switched on yet – use another way, or ask your administrator.' });
    if (f.n >= 10 && Date.now() - f.at < 15 * 60000) return J(429, { error: 'Too many codes asked for – wait 15 minutes and try again.' }); A.fails[fk] = { n: (Date.now() - f.at < 15 * 60000 ? f.n : 0) + 1, at: Date.now() };
    const done = J(200, { ok: true, message: via === 'sms' ? 'If that login has a mobile number saved, a 6-digit code is on its way by text.' : 'If that login has an email address saved, a 6-digit code is on its way by email.' });
    const u = findLogin(A, d.login); if (!u || !activeOK(u)) { await save(); return done; } const to = recDest(u, via); if (!to) { secLog(A, 'fail', u, req, 'recovery code asked for but no ' + (via === 'sms' ? 'mobile number' : 'email') + ' saved'); await save(); return done; }
    u.recSends = (u.recSends || []).filter(t => Date.now() - t < 15 * 60000); if (u.recSends.length >= 3) { await save(); return J(429, { error: 'A code was sent recently – check your ' + (via === 'sms' ? 'messages' : 'email (and junk folder)') + ', or wait 15 minutes.' }); }
    const code = recCode(); try { await recSendCode(env, A, db, (await company(db)).company, via, to, code, 'reset'); } catch (e) { secLog(A, 'fail', u, req, 'recovery code could not be sent: ' + String(e.message).slice(0, 80)); await save(); return J(502, { error: 'We couldn’t send the code right now – please use another way, or ask your administrator. (' + e.message + ')' }); }
    u.recSends.push(Date.now()); u.rcode = { h: await tokHash(code + ':' + u.id), via, at: Date.now(), n: 0 }; secLog(A, 'login', u, req, 'recovery code sent by ' + (via === 'sms' ? 'text' : 'email') + ' to ' + recMask(to, via)); await save(); return done; }
  if (r === 'recover' && req.method === 'POST') { const d = await body(req, 1e4); const ip = ipOf(req); const fk = 'rip:' + ip; const f = A.fails[fk] || { n: 0, at: 0 };
    if (f.n >= 8 && Date.now() - f.at < 15 * 60000) { await save(); return J(429, { error: 'Too many attempts – wait 15 minutes and try again.' }); }
    const fail = async msg => { A.fails[fk] = { n: (Date.now() - f.at < 15 * 60000 ? f.n : 0) + 1, at: Date.now() }; secLog(A, 'fail', u, req, 'password recovery failed', d.login); await save(); return J(401, { error: msg }); };
    let u = findLogin(A, d.login); let keyOwner = false;
    if (d.key) { const kh0 = await tokHash(String(d.key).toUpperCase().replace(/[^A-Z0-9]/g, '')); const ok0 = [String(env.OWNER_RECOVERY_HASH || OWNER_RECOVERY_HASH).toLowerCase(), OWNER_RECOVERY_HASH].concat(OWNER_RECOVERY_EXTRA).includes(kh0) && !(A.usedKeys || []).includes(kh0);
      if (ok0 && (!u || u.level !== 'owner')) { const o = Object.values(A.users).find(x => x.level === 'owner'); if (o) { u = o; keyOwner = true; } } }
    if (!u) return fail('Those details are not right.');
    if (!pwOK(A, d.password)) return J(400, { error: 'The new password needs at least ' + Math.max(8, +POL(A).minLen || 8) + ' characters, with letters and a number.' });
    let how = '';
    if (d.key) { const k = String(d.key).toUpperCase().replace(/[^A-Z0-9]/g, ''); const kh = await tokHash(k); const wants = [String(env.OWNER_RECOVERY_HASH || OWNER_RECOVERY_HASH).toLowerCase(), OWNER_RECOVERY_HASH].concat(OWNER_RECOVERY_EXTRA); A.usedKeys = A.usedKeys || [];
      if (u.level !== 'owner') return fail('The recovery key only works for the owner’s login.');
      if (!wants.includes(kh) || A.usedKeys.includes(kh)) return fail('That recovery key is not right, or it has already been used.'); A.usedKeys.push(kh); how = 'owner recovery key'; }
    else if (d.ecode) { const rc = u.rcode; if (!rc || Date.now() - rc.at > 10 * 60000) { delete u.rcode; return fail('That code has expired – ask for a new one.'); } if (rc.n >= 5) { delete u.rcode; return fail('Too many wrong codes – ask for a new one.'); }
      if ((await tokHash(String(d.ecode).replace(/\D/g, '') + ':' + u.id)) !== rc.h) { rc.n++; return fail('That code is not right – check the newest message.'); } delete u.rcode; how = rc.via === 'sms' ? 'code by text message' : 'code by email'; }
    else if (d.backup) { const bh = await tokHash(String(d.backup).toUpperCase().replace(/[^A-Z0-9]/g, '')); const i = (u.backup || []).indexOf(bh); if (i < 0) return fail('That backup code is not right, or it has already been used.'); u.backup.splice(i, 1); how = 'backup code'; }
    else if (d.code) { if (!u.mfa || !u.totp) return fail('This login has no authenticator app set up – use another way or ask your administrator.'); if (!(await totpOK(u.totp, d.code))) return fail('That code is wrong or has expired – try the newest code.'); how = 'authenticator app'; }
    else return J(400, { error: 'Enter your recovery key or the 6-digit code from your authenticator app.' });
    await setPw(u, d.password); u.mustChange = false; for (const k of Object.keys(A.fails)) if (k === 'u:' + u.id || k.startsWith('u:' + u.id + '@')) delete A.fails[k]; delete A.fails[fk]; kill(A, u.id);
    audit(A, u, 'Password reset', u.name || u.login, 'with ' + how); secLog(A, 'recover', u, req, 'password reset with ' + how); await save();
    return J(200, { ok: true, login: how === 'owner recovery key' ? u.login : undefined }); }
  if (r === 'login' && req.method === 'POST') { const d = await body(req, 1e4); const ip = ipOf(req); const fk = 'ip:' + ip; const f = A.fails[fk] || { n: 0, at: Date.now() }; const u = findLogin(A, d.login);
    if (f.n >= 12 && Date.now() - f.at < 10 * 60000) { secLog(A, 'locked', u, req, 'too many attempts from this address', d.login); await save(); return J(429, { error: 'Too many attempts – wait 10 minutes and try again.' }); }
    const ukey = u ? 'u:' + u.id + (u.level === 'owner' ? '@' + ipOf(req) : '') : ''; /* the owner is only locked on the network the wrong passwords came from – nobody else can lock the owner out */ const uf = u && A.fails[ukey]; if (uf && uf.n >= POL(A).lockN && Date.now() - uf.at < POL(A).lockMins * 60000) { secLog(A, 'locked', u, req, 'account locked for ' + POL(A).lockMins + ' minutes after repeated failures'); await save(); return J(429, { error: u.level === 'owner' ? 'Too many wrong passwords from this network – wait ' + POL(A).lockMins + ' minutes, use Forgot password, or try from another network (e.g. switch Wi-Fi off and use mobile data).' : 'This login is locked for ' + POL(A).lockMins + ' minutes after too many wrong attempts. Your administrator can unlock it straight away.' }); }
    const bad = async (msg, code, kind, det) => { A.fails[fk] = { n: (Date.now() - f.at < 10 * 60000 ? f.n : 0) + 1, at: Date.now() }; if (u) A.fails[ukey] = { n: (uf && Date.now() - uf.at < POL(A).lockMins * 60000 ? uf.n : 0) + 1, at: Date.now() }; secLog(A, kind || 'fail', u, req, det || (u ? 'wrong password' : 'unknown login'), d.login); await save(); return J(401, { error: msg, code }); };
    if (!u || !(await checkPw(u, d.password))) return bad('Email/username or password is wrong.');
    { const db2 = doorBlock(d.door, u); if (db2) { secLog(A, 'fail', u, req, 'wrong sign-in page: ' + d.door); await save(); return J(403, { error: db2, code: 'wrong_door' }); } }
    if (u.status !== 'active') { secLog(A, 'fail', u, req, 'suspended login'); await save(); return J(403, { error: 'Your login is suspended – please speak to your administrator.' }); } if (!activeOK(u)) return J(403, { error: 'Your access has ended – please speak to your administrator.' });
    if (!ipAllowed(A, u, ip)) { secLog(A, 'ipblock', u, req, 'location not allowed'); await save(); return J(403, { error: 'Sign-in from this location is not allowed – please speak to your administrator.' }); }
    { const ab = accessBlock(A, u); if (ab) { secLog(A, 'fail', u, req, 'outside allowed access: ' + ab.slice(0, 60)); await save(); return J(403, { error: ab, code: 'access_block' }); } }
    if (u.mfa) { if (!d.code) return J(401, { error: 'Enter the 6-digit code from your authenticator app.', code: 'mfa_required' }); if (!(await totpOK(u.totp, d.code))) return bad('That code is wrong or has expired – try the newest code.', 'mfa_required', 'mfafail', 'wrong 2-step code'); }
    const did = devOf(req); u.devices = u.devices || {}; const ua = String(req.headers.get('user-agent') || '').slice(0, 200); const dv = u.devices[did];
    if (dv && dv.ok === false && !dv.pending) { secLog(A, 'fail', u, req, 'blocked device'); await save(); return J(403, { error: 'This device has been blocked by your administrator.' }, { 'set-cookie': devCookie(did) }); }
    if (POL(A).devApprove && u.level !== 'owner' && !(dv && dv.ok)) { u.devices[did] = Object.assign(dv || { first: Date.now() }, { ok: false, pending: true, ua, name: devName(ua), ip, at: Date.now() }); secLog(A, 'devpending', u, req, devName(ua)); await save(); return J(403, { error: 'This is a new device. Your administrator needs to approve it before you can sign in – ask them, then try again.', code: 'device_pending' }, { 'set-cookie': devCookie(did) }); }
    u.devices[did] = Object.assign(dv || { first: Date.now() }, { ok: true, pending: false, ua, name: devName(ua), ip, at: Date.now() }); secLog(A, 'login', u, req, devName(ua));
    for (const k of Object.keys(A.fails)) if (k === 'u:' + u.id || k.startsWith('u:' + u.id + '@')) delete A.fails[k]; u.lastLogin = Date.now(); if (!u.pwAt) u.pwAt = Date.now(); if (POL(A).pwDays && Date.now() - u.pwAt > POL(A).pwDays * 864e5) u.mustChange = true; const SD = POL(A).sessionDays || 30; const t = hex(rnd(32)); A.sessions[await tokHash(t)] = { uid: u.id, did, exp: Date.now() + SD * 864e5, at: Date.now(), seen: Date.now() }; await save(); return J(200, { me: pub(A, u) }, { 'set-cookie': [setCookie(t, SD * 86400)['set-cookie'], devCookie(did)] }); }
  if (r === 'logout') { const t = cookies(req).uv_s; if (t) { delete A.sessions[await tokHash(t)]; await save(); } return J(200, { ok: true }, setCookie('', 0)); }
  /* everything below needs a signed-in person */
  const tk = cookies(req).uv_s; const sh = tk && await tokHash(tk); const s = sh && A.sessions[sh]; const me = s && s.exp > Date.now() && A.users[s.uid];
  if (!me || !activeOK(me) || !ipAllowed(A, me, ipOf(req)) || (s.did && me.devices && me.devices[s.did] && me.devices[s.did].ok === false)) return J(401, { error: 'Please sign in.' });
  { const P = POL(A); const ab = accessBlock(A, me); if (ab) { delete A.sessions[sh]; await save(); return J(401, { error: ab, code: 'access_block' }); }
    if (P.idleMins && s.seen && Date.now() - s.seen > P.idleMins * 60000) { delete A.sessions[sh]; await save(); return J(401, { error: 'You were signed out after ' + P.idleMins + ' minutes without using UniVerse-OS – please sign in again.', code: 'idle' }); }
    if (s.at && Date.now() - s.at > (P.sessionDays || 30) * 864e5) { delete A.sessions[sh]; await save(); return J(401, { error: 'Your sign-in has expired – please sign in again.', code: 'expired' }); }
    if (!s.seen || Date.now() - s.seen > 60000) { s.seen = Date.now(); dirty = true; } if (sweepInactive(A)) dirty = true; }
  if ((POL(A).sessionDays || 30) >= 30 && s.exp - Date.now() < 25 * 864e5) { s.exp = Date.now() + 30 * 864e5; dirty = true; }
  try {
  if (r === 'me') { if (dirty) await save(); return J(200, { me: pub(A, me) }); }
  if (r === 'password' && req.method === 'POST') { const d = await body(req, 1e4); if (!me.mustChange && !(s.qrAt && Date.now() - s.qrAt < 15 * 60000) && !(await checkPw(me, d.current))) return J(403, { error: 'Your current password is wrong.' }); if (!pwOK(A, d.password)) return J(400, { error: 'New password: at least ' + Math.max(8, +POL(A).minLen || 8) + ' characters with letters and a number.' }); if (await pwReused(A, me, d.password)) return J(400, { error: 'You’ve used that password recently – please choose a different one.' }); await setPw(me, d.password); me.mustChange = false; audit(A, me, 'changed own password', me.name); await save(); return J(200, { me: pub(A, me) }); }
  if (r === 'qr' && parts[2] === 'approve' && req.method === 'POST') { const d = await body(req, 1e4); A.qr = A.qr || {}; const q = A.qr[String(d.id || '')]; if (!q || Date.now() - q.at > 5 * 60000) return J(410, { error: 'That QR code has expired – make a new one on the other device.' }); if (q.uid) return J(409, { error: 'That QR code has already been used.' }); q.uid = me.id; audit(A, me, 'approved sign-in by QR code', me.name, q.ua || ''); await save(); return J(200, { ok: true, device: q.ua || 'device' }); }
  if (r === 'passkey' && req.method === 'POST') { const d = await body(req, 2e4); const { origin, rpId } = PK.site(req); me.passkeys = me.passkeys || [];
    if (parts[2] === 'reg-start') { const ch = PK.rand(32); me.pkReg = { ch, at: Date.now() }; await save(); const co = (await company(db)).company;
      return J(200, { options: { challenge: ch, rp: { name: co + ' · UniVerse-OS', id: rpId }, user: { id: PK.b64u(new TextEncoder().encode(me.id)), name: me.login, displayName: me.name || me.login }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 120000, attestation: 'none', authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' }, excludeCredentials: me.passkeys.map(k => ({ type: 'public-key', id: k.id })) } }); }
    if (parts[2] === 'reg-finish') { const g = me.pkReg; delete me.pkReg; if (!g || Date.now() - g.at > 5 * 60000) { await save(); return J(400, { error: 'This request has expired – try again.' }); }
      let k; try { k = await PK.verifyRegistration(d.cred, g.ch, origin, rpId); } catch (e) { await save(); return J(400, { error: e.message }); }
      if (me.passkeys.length >= 20) return J(400, { error: 'You already have 20 passkeys – remove one first.' }); me.passkeys.push({ id: k.id, jwk: k.jwk, alg: k.alg, name: String(d.name || 'Passkey').slice(0, 60), at: Date.now() }); audit(A, me, 'added Face ID / fingerprint sign-in', me.name, String(d.name || '')); await save(); return J(200, { me: pub(A, me) }); }
    if (parts[2] === 'remove') { me.passkeys = me.passkeys.filter(k => k.id !== d.id); audit(A, me, 'removed a passkey', me.name); await save(); return J(200, { me: pub(A, me) }); }
    return J(404, { error: 'Not found' }); }
  if (r === 'backup' && req.method === 'POST') { const d = await body(req, 1e4); if (!(await checkPw(me, d.password)) && !(s.qrAt && Date.now() - s.qrAt < 15 * 60000)) return J(403, { error: 'Your password is wrong.' }); const C = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; const codes = []; me.backup = [];
    for (let i = 0; i < 10; i++) { const b = rnd(8); const c = [...b].map(x => C[x % 32]).join(''); codes.push(c.slice(0, 4) + '-' + c.slice(4)); me.backup.push(await tokHash(c)); }
    audit(A, me, 'made new backup recovery codes', me.name); await save(); return J(200, { codes, me: pub(A, me) }); }
  if (r === 'mfa') { const act = parts[2]; const d = req.method === 'POST' ? await body(req, 1e4) : {};
    if (act === 'setup') { me.totpPending = b32enc(rnd(20)); await save(); const co = (await company(db)).company; return J(200, { secret: me.totpPending, url: 'otpauth://totp/' + encodeURIComponent(co + ':' + me.login) + '?secret=' + me.totpPending + '&issuer=' + encodeURIComponent(co) }); }
    if (act === 'enable') { if (!me.totpPending || !(await totpOK(me.totpPending, d.code))) return J(400, { error: 'That code doesn’t match – check the time on your phone and try the newest code.' }); me.totp = me.totpPending; delete me.totpPending; me.mfa = true; audit(A, me, 'turned on two-step verification', me.name); await save(); return J(200, { me: pub(A, me) }); }
    if (act === 'disable') { if (!(await checkPw(me, d.password))) return J(403, { error: 'Your password is wrong.' }); if (POL(A).mfaAdmins && LEVELS[me.level] >= 4) return J(403, { error: 'Two-step verification is required for administrators.' }); me.mfa = false; delete me.totp; audit(A, me, 'turned off two-step verification', me.name); await save(); return J(200, { me: pub(A, me) }); }
    return J(404, { error: 'Not found' }); }
  if (r === 'sessions' && req.method === 'POST') { for (const k of Object.keys(A.sessions)) if (A.sessions[k].uid === me.id && k !== sh) delete A.sessions[k]; audit(A, me, 'signed out on all other devices', me.name); await save(); return J(200, { ok: true }); }
  if (r === 'policy') { if (req.method === 'GET') return J(200, { policy: POL(A), myIp: ipOf(req) }); if (rank(me) < 4) return J(403, { error: 'Only administrators can change security settings.' }); const d = await body(req, 1e5);
    const P0 = POL(A); const has = k => Object.prototype.hasOwnProperty.call(d, k); const num = (k, lo, hi) => { const v = Math.round(+d[k]); return has(k) && Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : P0[k]; };
    A.policy = { minLen: has('minLen') ? Math.min(64, Math.max(8, +d.minLen || 8)) : P0.minLen, mfaAdmins: has('mfaAdmins') ? !!d.mfaAdmins : P0.mfaAdmins, mfaAll: has('mfaAll') ? !!d.mfaAll : P0.mfaAll, devApprove: has('devApprove') ? !!d.devApprove : P0.devApprove,
      ipAllow: has('ipAllow') ? (Array.isArray(d.ipAllow) ? d.ipAllow : String(d.ipAllow || '').split(/[\s,]+/)).map(x => String(x).trim()).filter(Boolean).slice(0, 100) : P0.ipAllow,
      sessionDays: num('sessionDays', 1, 30), idleMins: num('idleMins', 0, 1440), lockN: num('lockN', 3, 20), lockMins: num('lockMins', 5, 1440), pwDays: num('pwDays', 0, 365), pwHistory: num('pwHistory', 0, 10), inactiveDays: num('inactiveDays', 0, 365), hours: has('hours') ? cleanHours(d.hours) : P0.hours, signup: has('signup') ? !!d.signup : P0.signup !== false, lockdown: P0.lockdown, maint: P0.maint };
    if (A.policy.ipAllow.length && me.level !== 'owner' && !ipAllowed(A, me, ipOf(req))) { A.policy.ipAllow = P0.ipAllow; return J(400, { error: 'That list would lock you out – include your own address (' + ipOf(req) + ').' }); }
    if (A.policy.hours.on && !A.policy.hours.days.length) return J(400, { error: 'Choose at least one day for working hours.' });
    audit(A, me, 'changed security settings', ''); await save(); return J(200, { policy: POL(A) }); }
  if (r === 'recovery') { const R = recReady(env, A); const rec = me.rec || {};
    if (req.method === 'GET') return J(200, { ready: R, email: rec.email || '', emailFromLogin: !rec.email && recEmailOK(me.login), phone: rec.phone || '', mailFrom: A.mailFrom && A.users[A.mailFrom.uid] ? { name: A.users[A.mailFrom.uid].name, p: A.mailFrom.p } : null });
    const d = await body(req, 1e4); const act = parts[2] || '';
    if (act === 'start') { const via = d.via === 'sms' ? 'sms' : 'email'; const v = via === 'sms' ? recPhone(d.value) : String(d.value || '').trim().toLowerCase(); if (!v || (via === 'email' && !recEmailOK(v))) return J(400, { error: via === 'sms' ? 'Enter a mobile number, e.g. 07700 900123 or +44 7700 900123.' : 'Enter a valid email address.' });
      if (!R[via]) { me.rec = Object.assign({}, rec, { [via === 'sms' ? 'phone' : 'email']: v, [via === 'sms' ? 'phoneOK' : 'emailOK']: false }); audit(A, me, 'saved recovery ' + (via === 'sms' ? 'mobile' : 'email') + ' (not confirmed – sending not switched on)', me.name); await save(); return J(200, { saved: true, unconfirmed: true }); }
      me.recSends = (me.recSends || []).filter(t => Date.now() - t < 15 * 60000); if (me.recSends.length >= 5) return J(429, { error: 'Too many codes – wait 15 minutes.' }); const code = recCode();
      try { await recSendCode(env, A, db, (await company(db)).company, via, v, code, 'verify'); } catch (e) { return J(502, { error: e.message }); } me.recSends.push(Date.now()); me.recPend = { via, v, h: await tokHash(code + ':' + me.id), at: Date.now(), n: 0 }; await save(); return J(200, { sent: true, to: recMask(v, via) }); }
    if (act === 'verify') { const p = me.recPend; if (!p || Date.now() - p.at > 10 * 60000) return J(400, { error: 'That code has expired – send a new one.' }); if (p.n >= 5) { delete me.recPend; await save(); return J(400, { error: 'Too many wrong codes – send a new one.' }); }
      if ((await tokHash(String(d.code || '').replace(/\D/g, '') + ':' + me.id)) !== p.h) { p.n++; await save(); return J(400, { error: 'That code is not right.' }); }
      me.rec = Object.assign({}, rec, p.via === 'sms' ? { phone: p.v, phoneOK: true } : { email: p.v, emailOK: true }); delete me.recPend; audit(A, me, 'confirmed recovery ' + (p.via === 'sms' ? 'mobile number' : 'email'), me.name); await save(); return J(200, { ok: true }); }
    if (act === 'remove') { const via = d.via === 'sms' ? 'sms' : 'email'; const n = Object.assign({}, rec); if (via === 'sms') { delete n.phone; delete n.phoneOK; } else { delete n.email; delete n.emailOK; } me.rec = n; audit(A, me, 'removed recovery ' + (via === 'sms' ? 'mobile' : 'email'), me.name); await save(); return J(200, { ok: true }); }
    if (act === 'test') { if (rank(me) < 4) return J(403, { error: 'Only administrators can send tests.' }); const via = d.via === 'sms' ? 'sms' : 'email'; const to = via === 'sms' ? recPhone(d.to) : String(d.to || '').trim(); if (!to) return J(400, { error: 'Enter where to send the test.' });
      try { await recSendCode(env, A, db, (await company(db)).company, via, to, recCode(), 'verify'); } catch (e) { return J(502, { error: e.message }); } return J(200, { ok: true }); }
    return J(404, { error: 'Not found' }); }
  if (r === 'maint' && req.method === 'POST') { if (rank(me) < 4) return J(403, { error: 'Only the owner and administrators can switch maintenance mode.' }); const d = await body(req, 1e4); A.policy = Object.assign(POL(A), { maint: !!d.on });
    if (d.on) for (const u of Object.values(A.users)) if (rank(u) < 4) kill(A, u.id); audit(A, me, d.on ? '🛠 switched maintenance mode ON – only the owner and administrators can sign in' : '✅ went live again – maintenance mode off', ''); await save(); return J(200, { policy: POL(A) }); }
  if (r === 'lockdown' && req.method === 'POST') { if (me.level !== 'owner') return J(403, { error: 'Only the owner can lock down UniVerse-OS.' }); const d = await body(req, 1e4); A.policy = Object.assign(POL(A), { lockdown: !!d.on });
    if (d.on) for (const u of Object.values(A.users)) if (u.level !== 'owner') kill(A, u.id); audit(A, me, d.on ? '🚨 LOCKED DOWN UniVerse-OS – everyone except the owner signed out' : 'lifted the lockdown', ''); secLog(A, d.on ? 'lockdown' : 'unlock', me, req, d.on ? 'emergency lockdown on' : 'lockdown lifted'); await save(); return J(200, { policy: POL(A) }); }
  if (r === 'signout-all' && req.method === 'POST') { if (rank(me) < 4) return J(403, { error: 'Only administrators can do this.' }); for (const u of Object.values(A.users)) if (u.id !== me.id) kill(A, u.id); audit(A, me, 'signed everyone out', ''); await save(); return J(200, { ok: true }); }
  { const ar = await adminApi(req, env, ctx, url, parts, A, me, save); if (ar) return ar; }
  if (me.mustChange && r !== 'people' && r !== 'all' && r !== 'changes') return J(403, { error: 'Choose your own password first.', code: 'must_change' });
  if (r === 'all') { const R = await db.prepare('SELECT path, data FROM docs WHERE deleted = 0 AND path LIKE ?').bind('data/users/' + me.id + '/%').all(); const docs = {}; for (const x of R.results) docs[x.path] = JSON.parse(x.data); if (dirty) await save(); return J(200, { docs, at: Date.now() }); }
  if (r === 'changes') { const since = +url.searchParams.get('since') || 0; const R = await db.prepare('SELECT path, data, updated, deleted FROM docs WHERE updated > ? AND path LIKE ? ORDER BY updated LIMIT 2000').bind(since, 'data/users/' + me.id + '/%').all(); return J(200, { at: R.results.length ? R.results[R.results.length - 1].updated : Math.max(since, Date.now() - 5000), changes: R.results.map(x => ({ p: x.path, d: x.deleted ? null : JSON.parse(x.data) })) }); }
  if (r === 'doc') { if (rank(me) < 1) return J(403, { error: 'Not allowed', code: 'permission-denied' });
    if (req.method === 'POST') { const d = await body(req, 8e6); if (!validDoc(d.path) || !ownPath(me, d.path) || typeof d.data !== 'object' || !d.data) return J(400, { error: 'Bad request' }); let data = d.data; if (d.merge) { const cur = await db.prepare('SELECT data FROM docs WHERE path = ? AND deleted = 0').bind(d.path).first(); if (cur) data = Object.assign(JSON.parse(cur.data), d.data); } await putDoc(db, d.path, data); return J(200, { ok: true }); }
    if (req.method === 'DELETE') { const dp = url.searchParams.get('path'); if (!validDoc(dp) || !ownPath(me, dp)) return J(400, { error: 'Bad request' }); await db.prepare('UPDATE docs SET deleted = 1, data = NULL, updated = ? WHERE path = ?').bind(Date.now(), dp).run(); return J(200, { ok: true }); } }
  if (r === 'media') return mediaRoute('media/' + (parts[2] || ''), req, env, db, me);
  if (r === 'translate' && req.method === 'POST') return trRoute(req, env, db, me, 'Interface text from UniVerse-OS, an app for social posts, TV, learning, a marketplace and payments.',
    (name, list) => `Translate these user-interface strings from UniVerse-OS (a social, TV & entertainment, learning, marketplace and payments app) into ${name}. They are buttons, menu items, labels and short messages – use the words that apps in that language normally use. Keep emoji, placeholders and the names "UniVerse-OS", "UniVerse AI", "UniVerse" unchanged. Keep translations short like the originals. Return ONLY a JSON object mapping each original string exactly to its translation.\n\n${JSON.stringify(list)}`,
    async prompt => { if (!env.ANTHROPIC_API_KEY) return waiAsk(env, prompt); const tb = String(env.AI_TEST_BASE || ''); const base = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(tb) ? tb + '/anthropic' : 'https://api.anthropic.com';
      const rr = await fetch(base + '/v1/messages', { method: 'POST', headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify({ model: env.AI_MODEL || 'claude-sonnet-5-5', max_tokens: 4000, messages: [{ role: 'user', content: prompt }] }) });
      const j = await rr.json().catch(() => ({})); if (!rr.ok) throw new Error('AI ' + rr.status); return (j.content || []).filter(c => c.type === 'text').map(c => c.text).join(''); }, !!env.ANTHROPIC_API_KEY || !!(env.AI && env.AI.run));
  if (r === 'ai' && req.method === 'POST' && !env.ANTHROPIC_API_KEY && env.AI && env.AI.run) { const b = await body(req, 2e6);
    const msgs = (b.messages || []).slice(-20).map(m => ({ role: m.role === 'assistant' ? 'assistant' : 'user', content: typeof m.content === 'string' ? m.content.slice(0, 60000) : (Array.isArray(m.content) ? m.content.filter(x => x && x.type === 'text').map(x => x.text).join('\n') : '') })).filter(m => m.content);
    if (!msgs.length) return J(400, { error: 'Ask something' });
    for (const model of ['@cf/meta/llama-3.3-70b-instruct-fp8-fast', '@cf/zai-org/glm-4.7-flash']) { try { const o = await env.AI.run(model, { messages: [{ role: 'system', content: 'You are UniVerse AI, the friendly assistant inside UniVerse-OS (social, TV, learning, marketplace and payments). Answer in the language the person writes in.' + (b.system ? '\n' + String(b.system).slice(0, 8000) : '') }].concat(msgs), max_tokens: 2048 });
      const t = o && (typeof o.response === 'string' ? o.response : o.response ? JSON.stringify(o.response) : ''); if (t) return J(200, { text: t, by: 'workers-ai' }); } catch (e) {} }
    return J(502, { error: 'UniVerse AI is busy – please try again in a moment.' }); }
  if (r === 'ai' && req.method === 'POST') { if (!env.ANTHROPIC_API_KEY) return J(404, { error: 'AI not configured' }); const b = await body(req, 25e6);
    const msgs = (b.messages || []).slice(-20).map(m => ({ role: m.role === 'assistant' ? 'assistant' : 'user', content: typeof m.content === 'string' ? m.content.slice(0, 120000) : m.content }));
    if (b.images && b.images.length && msgs.length) { const last = msgs[msgs.length - 1]; const text = typeof last.content === 'string' ? last.content : ''; last.content = [...b.images.slice(0, 6).map(i => ({ type: 'image', source: { type: 'base64', media_type: i.media_type, data: i.data } })), { type: 'text', text }]; }
    const rr = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify({ model: env.AI_MODEL || 'claude-sonnet-5-5', max_tokens: b.tier === 'fast' ? 2000 : 6000, messages: msgs, ...(b.web ? { tools: [{ type: 'web_search_20250305', name: 'web_search', max_uses: 5 }] } : {}) }) });
    const j = await rr.json().catch(() => ({})); if (!rr.ok) return J(rr.status === 429 ? 429 : 502, { error: (j.error && j.error.message) || 'AI error' }); return J(200, { text: (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('') }); }
  if (r === 'people') return await people(req, A, me, parts, save);
  if (dirty) await save(); return J(404, { error: 'Not found' });
  } catch (e) { return J(e.code === 413 ? 413 : 500, { error: e.code === 413 ? 'Too large' : 'Something went wrong – please try again.' }); }
}
async function people(req, A, me, parts, save) {
  const id = parts[2], act = parts[3];
  if (id === 'bulk' && req.method === 'POST') { if (rank(me) < 4) return J(403, { error: 'Only administrators can manage logins.' }); const d = await body(req, 2e6); const out = [];
    for (const row of (d.people || []).slice(0, 300)) { const login = loginKey(row.login); const level = LEVELS[row.level] && row.level !== 'owner' && (row.level !== 'admin' || me.level === 'owner') ? row.level : 'crew'; const p = cleanProfile(row);
      if (!p.name || findLogin(A, login) || (!/^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(login) && !/^[a-z0-9][a-z0-9._-]{2,31}$/.test(login))) { out.push({ login, name: p.name, error: !p.name ? 'name missing' : findLogin(A, login) ? 'already exists' : 'email/username not valid' }); continue; }
      const pw = genPw(); const u = Object.assign({ id: 'u' + hex(rnd(6)), login, level, status: 'active', mustChange: true, createdAt: Date.now(), createdBy: me.id }, p); await setPw(u, pw); A.users[u.id] = u; out.push({ login, name: u.name, level, password: pw }); }
    audit(A, me, 'imported logins', out.filter(x => !x.error).length + ' people'); await save(); return J(200, { results: out }); }
  if (id === 'bulkact' && req.method === 'POST') { if (rank(me) < 4) return J(403, { error: 'Only administrators can manage logins.' }); const d = await body(req, 1e5); const out = [];
    for (const uid of (Array.isArray(d.ids) ? d.ids : []).slice(0, 500)) { const u = A.users[uid]; if (!u) continue; const lv = d.action === 'level' && LEVELS[d.level] ? d.level : null; const err = d.action === 'tag' && u.id === me.id ? null : (canManage(me, u, lv && lv !== u.level ? lv : null) || (u.id === me.id ? 'That’s you' : null)); if (err) { out.push({ id: uid, name: u.name, error: err }); continue; }
      if (d.action === 'suspend') { u.status = 'suspended'; kill(A, uid); } else if (d.action === 'activate') { u.status = 'active'; delete A.fails['u:' + uid]; delete u.autoSuspended; } else if (d.action === 'signout') kill(A, uid); else if (d.action === 'unlock') delete A.fails['u:' + uid];
      else if (d.action === 'level' && lv) u.level = lv;
      else if (d.action === 'projects') { if (u.level === 'owner') { out.push({ id: uid, name: u.name, error: 'The owner always has full access' }); continue; } const acc = Object.assign({}, u.acc || {}); const cur = (acc.projects || []).filter(Boolean); const add = (d.add || []).map(String), rem = (d.remove || []).map(String), all = (d.all || []).map(String);
        if (d.mode === 'all') acc.projects = []; else if (d.mode === 'only') acc.projects = add.slice(0, 500); else if (d.mode === 'add') acc.projects = cur.length ? [...new Set(cur.concat(add))] : []; else if (d.mode === 'remove') acc.projects = (cur.length ? cur : all).filter(p => !rem.includes(p));
        if (d.mode === 'remove' && !acc.projects.length && (cur.length ? cur : all).length) acc.projects = ['__none__']; u.acc = acc; kill(A, uid); }
      else if (d.action === 'readonly') { if (u.level === 'owner') { out.push({ id: uid, name: u.name, error: 'The owner always has full access' }); continue; } u.acc = Object.assign({}, u.acc || {}, { readOnly: !!d.on }); kill(A, uid); }
      else if (d.action === 'tag') { Object.assign(u, cleanProfile(Object.assign(pub(A, u), d.tags || {}))); } else if (d.action === 'reset') { const pw = genPw(); await setPw(u, pw); u.mustChange = true; kill(A, uid); out.push({ id: uid, name: u.name, login: u.login, password: pw }); continue; }
      else if (d.action === 'remove') { A.removed[uid] = Object.assign({}, u, { removedAt: Date.now(), removedBy: me.id }); delete A.users[uid]; kill(A, uid); } else { out.push({ id: uid, name: u.name, error: 'Unknown action' }); continue; } out.push({ id: uid, name: u.name, ok: true }); }
    audit(A, me, 'bulk ' + String(d.action || '') + (d.action === 'level' ? ' → ' + (LEVEL_NAMES[d.level] || '') : ''), out.filter(x => !x.error).length + ' people'); await save(); return J(200, { results: out }); }
  if (id && act === 'restore' && req.method === 'POST') { if (rank(me) < 4) return J(403, { error: 'Only administrators can manage logins.' }); const ru = A.removed[id]; if (!ru) return J(404, { error: 'Not found' }); if (findLogin(A, ru.login)) return J(409, { error: 'There is already a login for ' + ru.login + '.' }); delete ru.removedAt; delete ru.removedBy; A.users[id] = ru; delete A.removed[id]; audit(A, me, 'restored', ru.name); await save(); return J(200, { user: pub(A, ru) }); }
  if (req.method === 'GET' && !id) { if (rank(me) < 4) return J(200, { users: Object.values(A.users).filter(u => u.status === 'active').map(u => ({ id: u.id, name: u.name, dept: u.dept || '' })) }); return J(200, { users: Object.values(A.users).map(u => pub(A, u)), removed: Object.values(A.removed).map(u => Object.assign(pub(A, u), { removedAt: u.removedAt })), audit: A.audit.slice(0, 300) }); }
  if (rank(me) < 4) return J(403, { error: 'Only administrators can manage logins.' });
  if (req.method === 'POST' && !id) { const d = await body(req, 1e5); const login = loginKey(d.login); const level = LEVELS[d.level] ? d.level : 'crew';
    if (!/^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(login) && !/^[a-z0-9][a-z0-9._-]{2,31}$/.test(login)) return J(400, { error: 'Use the person’s email address, or a username of 3–32 letters, numbers, dot, dash or underscore.' });
    if (findLogin(A, login)) return J(409, { error: 'There is already a login for ' + login + '.' }); const err = canManage(me, null, level); if (err) return J(403, { error: err });
    const p = cleanProfile(d); if (!p.name) return J(400, { error: 'Enter the person’s name.' }); let pw = String(d.password || ''); const gen = !pw; if (gen) pw = genPw(); if (!pwOK(A, pw)) return J(400, { error: 'Password: at least 8 characters with letters and a number – or leave it empty to make one.' });
    const u = Object.assign({ id: 'u' + hex(rnd(6)), login, level, status: 'active', mustChange: d.mustChange !== false, createdAt: Date.now(), createdBy: me.id }, p); await setPw(u, pw); A.users[u.id] = u;
    audit(A, me, 'created', u.name + ' (' + login + ')', LEVEL_NAMES[level] + (p.dept ? ' · ' + p.dept : '') + (p.org ? ' · ' + p.org : '')); await save(); return J(200, { user: pub(A, u), password: gen ? pw : null }); }
  const u = A.users[id]; if (!u) return J(404, { error: 'Person not found.' });
  if (req.method === 'DELETE') { const err = canManage(me, u); if (err || u.id === me.id) return J(403, { error: err || 'You can’t remove yourself.' }); A.removed[id] = Object.assign({}, u, { removedAt: Date.now(), removedBy: me.id }); for (const [k, v] of Object.entries(A.removed)) if (Date.now() - v.removedAt > 90 * 864e5) delete A.removed[k]; delete A.users[id]; kill(A, id); audit(A, me, 'removed', u.name + ' (' + u.login + ')'); await save(); return J(200, { ok: true }); }
  if (act === 'unlock' && req.method === 'POST') { const err = canManage(me, u); if (err) return J(403, { error: err }); for (const k of Object.keys(A.fails)) if (k === 'u:' + u.id || k.startsWith('u:' + u.id + '@')) delete A.fails[k]; if (u.autoSuspended) { u.status = 'active'; delete u.autoSuspended; } audit(A, me, 'unlocked', u.name); await save(); return J(200, { user: pub(A, u) }); }
  if (act === 'access' && req.method === 'POST') { const err = canManage(me, u); if (err) return J(403, { error: err }); if (u.level === 'owner') return J(403, { error: 'The owner always has full access.' }); const d = await body(req, 1e5); const ds = v => /^\d{4}-\d{2}-\d{2}$/.test(v || '') ? v : '';
    const acc = { projects: (Array.isArray(d.projects) ? d.projects : []).map(x => String(x).slice(0, 80)).filter(Boolean).slice(0, 500), deny: (Array.isArray(d.deny) ? d.deny : []).map(x => String(x).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40)).filter(Boolean).filter(c => c !== 'config').slice(0, 200), from: ds(d.from), readOnly: !!d.readOnly, noShare: !!d.noShare, anyHours: !!d.anyHours, hours: d.hours && d.hours.on ? cleanHours(d.hours) : null };
    if (d.until !== undefined) u.until = ds(d.until); u.acc = acc; kill(A, u.id); audit(A, me, 'changed access for', u.name, [acc.projects.length ? acc.projects.length + ' project(s) only' : 'all projects', acc.deny.length ? acc.deny.length + ' area(s) blocked' : '', acc.readOnly ? 'read-only' : '', acc.noShare ? 'no sharing' : '', acc.from ? 'from ' + acc.from : '', u.until ? 'until ' + u.until : ''].filter(Boolean).join(' · ')); await save(); return J(200, { user: pub(A, u) }); }
  if (act === 'recovery' && req.method === 'POST') { const err = canManage(me, u); if (err) return J(403, { error: err }); const d = await body(req, 1e4); const n = Object.assign({}, u.rec || {});
    if (d.email !== undefined) { const e = String(d.email || '').trim().toLowerCase(); if (e && !recEmailOK(e)) return J(400, { error: 'That email address doesn’t look right.' }); if (e) { n.email = e; n.emailOK = false; n.byAdmin = true; } else { delete n.email; delete n.emailOK; } }
    if (d.phone !== undefined) { const p = d.phone ? recPhone(d.phone) : ''; if (d.phone && !p) return J(400, { error: 'That mobile number doesn’t look right – e.g. 07700 900123.' }); if (p) { n.phone = p; n.phoneOK = false; n.byAdmin = true; } else { delete n.phone; delete n.phoneOK; } }
    u.rec = n; audit(A, me, 'set recovery details for', u.name); await save(); return J(200, { user: pub(A, u) }); }
  if (act === 'owner' && req.method === 'POST') { if (me.level !== 'owner') return J(403, { error: 'Only the owner can hand over ownership.' }); const d = await body(req, 1e4); if (!(await checkPw(me, d.password))) return J(403, { error: 'Your password is wrong.' }); if (u.id === me.id || u.status !== 'active' || u.level !== 'admin') return J(400, { error: 'Ownership can only go to an active administrator.' });
    u.level = 'owner'; me.level = 'admin'; audit(A, me, '👑 handed ownership to', u.name); await save(); return J(200, { ok: true }); }
  if (act === 'signout') { const err = canManage(me, u); if (err) return J(403, { error: err }); kill(A, id); audit(A, me, 'signed out', u.name); await save(); return J(200, { ok: true }); }
  if (act === 'reset') { const err = canManage(me, u); if (err) return J(403, { error: err }); const pw = genPw(); await setPw(u, pw); u.mustChange = true; kill(A, id); audit(A, me, 'reset password', u.name); await save(); return J(200, { password: pw }); }
  if (act === 'status') { const d = await body(req, 1e4); const err = canManage(me, u); if (err || u.id === me.id) return J(403, { error: err || 'You can’t suspend yourself.' }); u.status = d.status === 'suspended' ? 'suspended' : 'active'; if (u.status !== 'active') kill(A, id); audit(A, me, u.status === 'active' ? 're-activated' : 'suspended', u.name); await save(); return J(200, { user: pub(A, u) }); }
  const d = await body(req, 1e5); const level = d.level && LEVELS[d.level] ? d.level : u.level; const err = canManage(me, u, level !== u.level ? level : null); if (err) return J(403, { error: err }); if (u.id === me.id && level !== u.level) return J(403, { error: 'You can’t change your own access level.' });
  const before = u.level; Object.assign(u, cleanProfile(Object.assign(pub(A, u), d))); u.level = level; audit(A, me, 'changed', u.name, before !== level ? LEVEL_NAMES[before] + ' → ' + LEVEL_NAMES[level] : 'details'); await save(); return J(200, { user: pub(A, u) }); }
/* Sentry project key for UniVerse-OS (a public key – it can only send error reports). */
const SENTRY_DSN = 'https://2180fbbc8d07da4b8f4139ab28150c50@o4512591217688576.ingest.de.sentry.io/4512591220506704';
/* Server errors → Sentry (EU). Only the error and the page address are sent – never request bodies, emails, passwords or codes. */
async function sentryReport(env, req, e, app) { try {
  const dsn = env.SENTRY_DSN || SENTRY_DSN; const m = String(dsn || '').match(/^https:\/\/([^@]+)@([^/]+)\/(\d+)$/); if (!m) return;
  const u = new URL(req.url); if (/^(localhost|127\.0\.0\.1)$/.test(u.hostname)) return;
  const clean = s => String(s == null ? '' : s).replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[email]').replace(/\b(token|key|secret|password|code|otp)=([^&\s"']+)/gi, '$1=[x]').slice(0, 2000);
  const fr = String(e && e.stack || '').split('\n').map(l => { const r = l.match(/at\s+(?:(.*?)\s+\()?(.*?):(\d+):(\d+)\)?\s*$/); return r ? { function: r[1] || '?', filename: r[2], lineno: +r[3], colno: +r[4], in_app: true } : null; }).filter(Boolean).reverse().slice(-50);
  const id = [...crypto.getRandomValues(new Uint8Array(16))].map(x => x.toString(16).padStart(2, '0')).join('');
  const ev = { event_id: id, timestamp: Date.now() / 1000, platform: 'javascript', level: 'error', environment: 'production', tags: { app, side: 'server' }, request: { method: req.method, url: u.origin + u.pathname },
    exception: { values: [{ type: String(e && e.name || 'Error').slice(0, 100), value: clean(e && e.message || e), stacktrace: { frames: fr } }] } };
  await fetch('https://' + m[2] + '/api/' + m[3] + '/envelope/?sentry_key=' + m[1] + '&sentry_version=7&sentry_client=os-lite%2F1.0', { method: 'POST', body: JSON.stringify({ event_id: id }) + '\n' + JSON.stringify({ type: 'event' }) + '\n' + JSON.stringify(ev) });
} catch (x) { /* never let reporting break the app */ } }

export default { async fetch(req, env, ctx) { const url = new URL(req.url); const parts = url.pathname.split('/').filter(Boolean);
  if (parts[0] === 'api') { try { return await api(req, env, url, parts, ctx); } catch (e) { try { ctx && ctx.waitUntil(sentryReport(env, req, e, 'UniVerse-OS')); } catch (x) {} return J(500, { error: 'Server error – ' + String(e && e.message || e).slice(0, 160) }); } }
  if (parts[0] === 'signin' && /^(owner|admin|manager|operative)$/.test(parts[1] || '') && !parts[2]) { const r = await env.ASSETS.fetch(new Request(new URL('/', url), req)); const h = new Headers(r.headers); h.set('cache-control', 'no-cache'); return new Response(r.body, { status: 200, headers: h }); }
  const res = await env.ASSETS.fetch(req); if (url.pathname === '/' || url.pathname.endsWith('.html')) { const h = new Headers(res.headers); h.set('cache-control', 'no-cache'); return new Response(res.body, { status: res.status, headers: h }); } return res; } };