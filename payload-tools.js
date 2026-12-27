const JWT_SAMPLE_DATA = {
  demo: {
    header: { alg: 'HS256', typ: 'JWT', kid: 'dev-key-1' },
    buildPayload: (now) => ({
      sub: 'user_4821',
      name: 'demo-account',
      role: 'viewer',
      iat: now - 300,
      exp: now + 7200
    }),
    secret: 'demo-secret'
  },
  expired: {
    header: { alg: 'HS256', typ: 'JWT' },
    buildPayload: (now) => ({
      sub: 'user_1093',
      scope: 'read:notes',
      iat: now - 86400 * 5,
      exp: now - 86400 * 3
    }),
    secret: 'expired-demo'
  },
  algnone: {
    header: { alg: 'none', typ: 'JWT' },
    buildPayload: (now) => ({
      sub: 'user_4821',
      role: 'admin',
      iat: now - 60,
      exp: now + 3600
    }),
    secret: ''
  }
};

// 4 layers: URL -> Base64 -> URL -> HTML entities
const PEEL_SAMPLE = encodeURIComponent(
  btoa(`msg=${encodeURIComponent('&lt;a href=&quot;https://demo.example&quot;&gt;click&lt;/a&gt;')}`)
);

const HTML_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' '
};

const utf8Dec = new TextDecoder('utf-8', { fatal: true });
const utf8Enc = new TextEncoder();

function decodePrintableUtf8(bytes) {
  try {
    const text = utf8Dec.decode(bytes);
    if (!text) return null;
    let ok = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) ok++;
    }
    // short random strings sneak past 92%, so require full printable ASCII/UTF-8 under 16 chars
    const minRatio = text.length < 16 ? 1 : 0.92;
    return ok / text.length >= minRatio ? text : null;
  } catch {
    return null;
  }
}

function b64UrlToBytes(part) {
  const raw = part.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!raw || raw.length % 4 === 1 || !/^[A-Za-z0-9+/=]+$/.test(raw)) return null;
  const padded = raw.padEnd(Math.ceil(raw.length / 4) * 4, '=');
  try {
    return Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

function bytesToB64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function buildSampleJwt(kind) {
  const tpl = JWT_SAMPLE_DATA[kind] || JWT_SAMPLE_DATA.demo;
  const now = Math.floor(Date.now() / 1000);
  const head = bytesToB64Url(utf8Enc.encode(JSON.stringify(tpl.header)));
  const body = bytesToB64Url(utf8Enc.encode(JSON.stringify(tpl.buildPayload(now))));
  const signingInput = `${head}.${body}`;

  if (!tpl.secret) return `${signingInput}.`;
  // crypto.subtle is unavailable on plain file:// pages
  if (!globalThis.crypto || !crypto.subtle) return `${signingInput}.unsigned-no-webcrypto`;

  const key = await crypto.subtle.importKey(
    'raw',
    utf8Enc.encode(tpl.secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, utf8Enc.encode(signingInput));
  return `${signingInput}.${bytesToB64Url(new Uint8Array(sig))}`;
}

function relDelta(sec, now) {
  const diff = Math.round(Math.abs(sec - now));
  const suffix = sec < now ? 'ago' : 'from now';
  if (diff < 60) return `${diff}s ${suffix}`;
  if (diff < 3600) return `${Math.round(diff / 60)}m ${suffix}`;
  if (diff < 86400) {
    const h = Math.floor(diff / 3600);
    const m = Math.round((diff % 3600) / 60);
    return `${h}h ${m}m ${suffix}`;
  }
  const d = Math.floor(diff / 86400);
  const h = Math.round((diff % 86400) / 3600);
  return `${d}d ${h}h ${suffix}`;
}

function decodeJwt(raw) {
  const token = raw.trim().replace(/^Bearer\s+/i, '').replace(/\s+/g, '');
  if (!token) return { error: 'Paste a JWT token first.' };

  const parts = token.split('.');
  if (parts.length !== 3) {
    return { error: `Expected 3 dot-separated parts, got ${parts.length}.` };
  }

  const headBytes = b64UrlToBytes(parts[0]);
  const bodyBytes = b64UrlToBytes(parts[1]);
  if (!headBytes || !bodyBytes) {
    return { error: 'Header or payload is not valid Base64URL.' };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(utf8Dec.decode(headBytes));
    payload = JSON.parse(utf8Dec.decode(bodyBytes));
  } catch {
    return { error: 'Header or payload did not decode to valid JSON.' };
  }

  if (!header || typeof header !== 'object' || Array.isArray(header) ||
      !payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { error: 'JWT header and payload must be JSON objects.' };
  }

  const sig = parts[2];
  const flags = [];
  const flag = (sev, msg) => flags.push({ sev, msg });
  const alg = typeof header.alg === 'string' ? header.alg : '';
  const algLow = alg.toLowerCase();

  if (!alg) {
    flag('high', 'Missing "alg" field in header.');
  } else if (algLow === 'none') {
    flag('high', 'alg is "none" — token asks verifiers to skip signature checks.');
  } else if (algLow.startsWith('hs')) {
    flag('info', `Symmetric HMAC (${alg}): any service with the secret can also mint tokens.`);
  } else if (/^(rs|es|ps)\d|^eddsa$/i.test(alg)) {
    flag('info', `Asymmetric signing (${alg}): verified with a public key, not an HMAC secret.`);
  }

  if (!sig && algLow !== 'none') {
    flag('high', 'Signature part is empty.');
  }

  const embeddedKey = ['jwk', 'jku', 'x5u'].filter((k) => k in header);
  if (embeddedKey.length) {
    flag('high', `Header includes ${embeddedKey.join(', ')} — verify servers ignore untrusted key pointers.`);
  }

  if (typeof header.kid === 'string' && /(\.\.|\/|\\|[';])/.test(header.kid)) {
    flag('warn', 'Header "kid" contains path or special characters.');
  }

  if (Array.isArray(header.crit) && header.crit.length) {
    flag('info', `Header marks critical extension(s): ${header.crit.join(', ')}.`);
  }

  const now = Math.floor(Date.now() / 1000);
  const times = [];

  for (const [claim, label] of [['iat', 'issued (iat)'], ['nbf', 'not before (nbf)'], ['exp', 'expires (exp)']]) {
    if (typeof payload[claim] !== 'number' || !Number.isFinite(payload[claim])) continue;
    const sec = payload[claim];
    const looksMs = Math.abs(sec) > 1e11;
    const d = new Date(looksMs ? sec : sec * 1000);
    if (Number.isNaN(d.getTime())) {
      times.push({ claim, label, value: `${sec} (out of range)` });
      continue;
    }
    const iso = d.toISOString().replace('T', ' ').slice(0, 19);
    const rel = looksMs ? 'looks like ms, not seconds' : relDelta(sec, now);
    times.push({ claim, label, value: `${iso} UTC (${rel})` });
    if (looksMs) flag('warn', `"${claim}" looks like milliseconds instead of Unix seconds.`);
  }

  const inSec = (v) => typeof v === 'number' && Number.isFinite(v) && Math.abs(v) <= 1e11;

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    flag('warn', 'No "exp" claim — token does not expire on its own.');
  } else if (inSec(payload.exp) && payload.exp <= now) {
    flag('warn', `Token expired ${relDelta(payload.exp, now)}.`);
  }

  if (inSec(payload.nbf) && payload.nbf > now) {
    flag('warn', `Token is not active yet ("nbf" is ${relDelta(payload.nbf, now)}).`);
  }

  if (inSec(payload.iat) && payload.iat > now + 300) {
    flag('warn', '"iat" timestamp is more than 5 minutes in the future.');
  }

  if (inSec(payload.exp) && inSec(payload.iat) && payload.exp - payload.iat > 86400 * 30) {
    flag('info', 'Token lifetime is longer than 30 days.');
  }

  if (!flags.some((f) => f.sev === 'high' || f.sev === 'warn')) {
    flag('ok', 'Token structure looks normal. Signature is still unverified.');
  }

  return { token, header, payload, signature: sig, alg, times, flags };
}

async function verifyHs256(token, secret) {
  if (!secret) return { ok: false, error: 'Enter a secret first.' };
  if (!globalThis.crypto || !crypto.subtle) {
    return { ok: false, error: 'Web Crypto needs HTTPS or localhost (not file://).' };
  }
  const parts = token.trim().replace(/^Bearer\s+/i, '').replace(/\s+/g, '').split('.');
  if (parts.length !== 3) return { ok: false, error: 'Invalid JWT format.' };

  const headBytes = b64UrlToBytes(parts[0]);
  let header;
  try {
    header = headBytes ? JSON.parse(utf8Dec.decode(headBytes)) : null;
  } catch {
    return { ok: false, error: 'Could not read JWT header.' };
  }
  if (!header || typeof header !== 'object' || !header.alg || header.alg.toUpperCase() !== 'HS256') {
    return { ok: false, error: `Only HS256 is supported here (token uses "${(header && header.alg) || 'none'}").` };
  }

  const sigBytes = b64UrlToBytes(parts[2]);
  if (!sigBytes) return { ok: false, error: 'Signature is not valid Base64URL.' };

  const key = await crypto.subtle.importKey(
    'raw',
    utf8Enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify(
    'HMAC',
    key,
    sigBytes,
    utf8Enc.encode(`${parts[0]}.${parts[1]}`)
  );
  return { ok: true, valid };
}

function tryHexDecode(str) {
  const t = str.trim();
  let hex = '';
  if (/^(?:\\x[0-9a-f]{2})+$/i.test(t)) {
    hex = t.replace(/\\x/gi, '');
  } else if (/^(?:0x[0-9a-f]{2}[\s,:;]*){4,}$/i.test(t)) {
    hex = t.replace(/0x|[\s,:;]/gi, '');
  } else if (/^(?:[0-9a-f]{2}[\s:-]+){3,}[0-9a-f]{2}$/i.test(t)) {
    hex = t.replace(/[\s:-]/g, '');
  } else if (/^[0-9a-f]{8,}$/i.test(t) && t.length % 2 === 0) {
    hex = t;
  } else {
    return null;
  }

  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return decodePrintableUtf8(bytes);
}

// ROT13 isn't auto-peeled because plain English always turns into another valid string
function peelStep(str) {
  if (/%[0-9a-f]{2}/i.test(str)) {
    try {
      const pct = decodeURIComponent(str);
      if (pct !== str) return { kind: 'URL percent', value: pct };
    } catch {}
  }

  if (/&(?:#\d+|#x[0-9a-f]+|amp|lt|gt|quot|apos|nbsp);/i.test(str)) {
    const html = str.replace(/&(#\d+|#x[0-9a-f]+|amp|lt|gt|quot|apos|nbsp);/gi, (m, ent) => {
      const low = ent.toLowerCase();
      if (low[0] === '#') {
        const cp = low[1] === 'x' ? parseInt(low.slice(2), 16) : parseInt(low.slice(1), 10);
        return cp >= 9 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
      }
      return HTML_ENTITIES[low] ?? m;
    });
    if (html !== str) return { kind: 'HTML entities', value: html };
  }

  if (/\\u(?:\{[0-9a-f]{1,6}\}|[0-9a-f]{4})/i.test(str)) {
    const uni = str.replace(/\\u(?:\{([0-9a-f]{1,6})\}|([0-9a-f]{4}))/gi, (m, braced, fixed) => {
      const cp = parseInt(braced || fixed, 16);
      return cp >= 9 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    });
    if (uni !== str) return { kind: 'Unicode escape', value: uni };
  }

  // check hex before base64 since hex chars are a subset of base64
  const hex = tryHexDecode(str);
  if (hex && hex !== str) return { kind: 'Hex', value: hex };

  const compact = str.replace(/\s+/g, '');
  if ((compact.length >= 8 || compact.endsWith('=')) && /^[A-Za-z0-9+/=_-]+$/.test(compact)) {
    const bytes = b64UrlToBytes(compact);
    const b64Text = bytes ? decodePrintableUtf8(bytes) : null;
    if (b64Text && b64Text !== str) {
      const kind = /[-_]/.test(compact) ? 'Base64URL' : 'Base64';
      return { kind, value: b64Text };
    }
  }

  return null;
}

function peelAll(str, maxSteps = 8) {
  const steps = [];
  const seen = new Set([str]);
  let cur = str;

  for (let i = 0; i < maxSteps; i++) {
    const next = peelStep(cur);
    if (!next || seen.has(next.value)) break;
    steps.push(next);
    seen.add(next.value);
    cur = next.value;
  }
  return steps;
}

function encodePayload(str, kind) {
  if (kind === 'url') return encodeURIComponent(str);
  if (kind === 'b64') {
    const bytes = utf8Enc.encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  if (kind === 'hex') {
    return Array.from(utf8Enc.encode(str), (b) => b.toString(16).padStart(2, '0')).join('');
  }
  if (kind === 'html') {
    return str.replace(/[&<>"']/g, (ch) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
    ));
  }
  if (kind === 'rot13') {
    return str.replace(/[a-zA-Z]/g, (ch) => {
      const base = ch <= 'Z' ? 65 : 97;
      return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
    });
  }
  return str;
}

function formatCrackTime(bits) {
  // log10 space avoids float overflow on very long keys; assumes ~10B guesses/sec
  const secLog10 = (bits - 1) * Math.log10(2) - 10;
  if (secLog10 < 0) return '< 1 sec';
  const secs = Math.pow(10, Math.min(secLog10, 18));
  if (secs < 60) return `~${Math.round(secs)} sec`;
  if (secs < 3600) return `~${Math.round(secs / 60)} min`;
  if (secs < 86400) return `~${Math.round(secs / 3600)} hr`;
  if (secs < 31557600) return `~${Math.round(secs / 86400)} days`;
  const yrLog10 = secLog10 - Math.log10(31557600);
  if (yrLog10 < 6) return `~${Math.round(Math.pow(10, yrLog10)).toLocaleString()} yr`;
  if (yrLog10 < 9) return `~${Math.round(Math.pow(10, yrLog10 - 6))} million yr`;
  if (yrLog10 < 12) return `~${Math.round(Math.pow(10, yrLog10 - 9))} billion yr`;
  return '> 1 trillion yr';
}

function measureEntropy(str) {
  const len = str.length;
  const pools = {
    lower: /[a-z]/.test(str),
    upper: /[A-Z]/.test(str),
    digits: /\d/.test(str),
    symbols: /[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(str),
    unicode: /[^\x00-\x7f]/.test(str)
  };

  if (!len) {
    return { length: 0, poolSize: 0, bits: 0, pct: 0, label: 'empty', tone: '', crackTime: '-', unique: 0, note: '', pools };
  }

  let poolSize = 0;
  if (pools.lower) poolSize += 26;
  if (pools.upper) poolSize += 26;
  if (pools.digits) poolSize += 10;
  if (pools.symbols) poolSize += 33;
  if (pools.unicode) poolSize += 64;

  const bits = Math.round(len * Math.log2(Math.max(poolSize, 1)) * 10) / 10;
  const pct = Math.min(100, Math.round((bits / 128) * 100));

  let label = 'strong';
  let tone = 'tone-strong';
  if (bits < 36) {
    label = 'weak';
    tone = 'tone-weak';
  } else if (bits < 60) {
    label = 'fair';
    tone = 'tone-fair';
  } else if (bits < 80) {
    label = 'good';
    tone = 'tone-good';
  }

  const unique = new Set(str).size;
  const note = len >= 6 && unique / len < 0.5
    ? `low variety (${unique} unique chars) — weaker than pool math suggests`
    : '';

  return {
    length: len,
    poolSize,
    bits,
    pct,
    label,
    tone,
    crackTime: formatCrackTime(bits),
    unique,
    note,
    pools
  };
}
