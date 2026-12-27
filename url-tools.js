const URL_SAMPLES = {
  lookalike: 'https://login.paypa1-check.example/auth?utm_source=mail&utm_campaign=reset&fbclid=demo123&next=https%3A%2F%2Fother.test%2Fsignin',
  punycode: 'https://xn--pple-43d.test/account?id=4821&utm_medium=sms',
  redirect: `https://click.example/go?gclid=demo987&url=https%3A%2F%2Fdocs.example%2Freset&payload=${btoa('https://other-site.test/login')}`,
  ip: 'http://admin:pass@192.0.2.45:8080/signin?ref=mail&session=abc123'
};

const OPAQUE_SCHEMES = /^(javascript|data|vbscript|mailto|file|blob):/i;

const TRACKERS = new Set([
  'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'yclid', 'twclid', 'ttclid',
  'igshid', 'igsh', 'mc_cid', 'mc_eid', 'mkt_tok', 'oly_enc_id', 'oly_anon_id',
  'vero_id', '_hsenc', '_hsmi', '_ga', '_gl', 'icid', 'zanpid', 'fb_source',
  'fb_action_ids', 'rb_clickid', 's_kwcid', 'sc_lid', 'sc_uid', 'si', 'spm',
  'ref', 'ref_src', 'ref_url', 'referrer', 'trk', 'share_id'
]);

const TRACKER_PREFIXES = ['utm_', 'hsa_', 'pk_', 'mtm_', 'mc_'];

const REDIRECT_KEYS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'dest',
  'destination', 'goto', 'return', 'return_to', 'returnto', 'continue',
  'target', 'to', 'out', 'r', 'u', 'link', 'forward', 'callback'
]);

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rebrand.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'lnkd.in',
  's.id', 'bl.ink'
]);

const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'link', 'loan', 'gq', 'tk', 'ml',
  'cf', 'ga', 'buzz', 'cam', 'rest', 'cfd', 'sbs', 'icu', 'monster', 'work'
]);

const BRANDS = {
  paypal: ['paypal.com'],
  google: ['google.com', 'googleapis.com', 'googleusercontent.com'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'live.com', 'office.com'],
  amazon: ['amazon.com', 'amazon.in'],
  netflix: ['netflix.com'],
  github: ['github.com', 'github.io'],
  discord: ['discord.com', 'discordapp.com'],
  roblox: ['roblox.com'],
  steam: ['steampowered.com', 'steamcommunity.com']
};

const AUTH_WORDS = ['login', 'signin', 'verify', 'secure', 'account', 'password', 'wallet', 'update'];

function decodeB64(str) {
  const clean = str.trim();
  if (clean.length < 8 || clean.length % 4 === 1 || !/^[A-Za-z0-9+/=_-]+$/.test(clean)) {
    return null;
  }

  let b64 = clean.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';

  try {
    const bin = atob(b64);
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (!text || text === clean) return null;

    let ok = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) ok++;
    }
    return ok / text.length >= 0.92 ? text : null;
  } catch {
    return null;
  }
}

function checkHost(url, host, flag) {
  if (url.username || url.password) {
    flag('high', 'Has userinfo (@) before the host, often used to mask the real domain.', 35);
  }

  const ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) && host.split('.').every((n) => +n <= 255);
  if (ipv4 || host.startsWith('[') || /^(\d+|0x[0-9a-f]+)$/i.test(host)) {
    flag('warn', `Raw IP (${host}) instead of a domain name.`, 25);
  }

  const labels = host.split('.');
  if (labels.some((l) => l.startsWith('xn--'))) {
    flag('warn', 'Punycode (xn--) in hostname — watch for lookalike Unicode letters.', 30);
  }

  const bareHost = host.replace(/^www\./, '');
  if (SHORTENERS.has(bareHost)) {
    flag('info', `URL shortener (${bareHost}), real destination is hidden.`, 15);
  }

  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  if (tld && RISKY_TLDS.has(tld) && !ipv4) {
    flag('info', `Uses .${tld}, a TLD common in throwaway spam links.`, 10);
  }

  if (labels.length >= 5 && !ipv4) {
    flag('warn', `Deep subdomain chain (${labels.length} labels).`, 15);
  }

  if (host.length > 60) {
    flag('info', `Long hostname (${host.length} chars).`, 10);
  }

  if (url.port && url.port !== '80' && url.port !== '443') {
    flag('info', `Non-standard port :${url.port}.`, 10);
  }

  const pathExt = url.pathname.toLowerCase().match(/\.(exe|scr|msi|bat|cmd|ps1|hta|apk|iso)$/);
  if (pathExt) {
    flag('warn', `Path points to a downloadable executable/package (${pathExt[0]}).`, 20);
  }

  // fold digit/rn lookalikes on everything except the TLD
  const hostBase = labels.slice(0, -1).join('.');
  const hyphens = (hostBase.match(/-/g) || []).length;
  if (hyphens >= 3 && !ipv4) {
    flag('info', `Lots of hyphens in hostname (${hyphens}).`, 8);
  }

  const foldedBase = hostBase
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/8/g, 'b');
  // 1 can stand in for l (paypa1) or i (m1crosoft, d1scord)
  const variants = [foldedBase.replace(/1/g, 'l'), foldedBase.replace(/1/g, 'i')];

  for (const [brand, domains] of Object.entries(BRANDS)) {
    const legit = domains.some((d) => host === d || host.endsWith(`.${d}`));
    if (!legit && variants.some((v) => v.includes(brand))) {
      flag('high', `Hostname looks like "${brand}" (official: ${domains.join(', ')}).`, 35);
      return;
    }
  }

  const authHits = AUTH_WORDS.filter((w) => hostBase.includes(w));
  if (authHits.length) {
    flag('info', `Auth word in hostname: ${authHits.join(', ')}.`, 8);
  }
}

function inspectParams(url, host, autoDecode, flag) {
  const params = [];
  let trackers = 0;
  let redirectFlagged = false;
  let i = 0;

  for (const [key, value] of url.searchParams.entries()) {
    const kl = key.toLowerCase();
    const isTracker = TRACKERS.has(kl) || TRACKER_PREFIXES.some((p) => kl.startsWith(p));
    if (isTracker) trackers++;

    const notes = [];
    let decoded = '';
    let cur = value;

    if (autoDecode) {
      for (let pass = 0; pass < 2 && /%[0-9a-f]{2}/i.test(cur); pass++) {
        try {
          const pct = decodeURIComponent(cur);
          if (pct === cur) break;
          decoded = pct;
          cur = pct;
          notes.push(pass === 0 ? 'url-decoded' : 'double url-decoded');
        } catch {
          break;
        }
      }

      const b64 = decodeB64(cur);
      if (b64 !== null) {
        decoded = b64;
        cur = b64;
        notes.push('base64');
      }
    }

    let pointsElsewhere = false;
    let targetHost = '';
    const trimmed = cur.trim();
    const protoRel = /^\/\/[a-z0-9.-]+/i.test(trimmed);
    if (/^(javascript|data|vbscript):/i.test(trimmed)) {
      notes.push('executable scheme');
      flag('high', `Param "${key}" holds an executable scheme (${trimmed.split(':')[0].toLowerCase()}:).`, 40);
    } else if (/^https?:\/\//i.test(trimmed) || protoRel) {
      try {
        const nested = new URL(protoRel ? `https:${trimmed}` : trimmed);
        targetHost = nested.hostname.toLowerCase();
        if (host && targetHost && targetHost !== host) {
          pointsElsewhere = true;
          notes.push(`external url -> ${targetHost}`);
        } else if (targetHost) {
          notes.push('nested url');
        }
      } catch {
        notes.push('url-like value');
      }
    }

    if (pointsElsewhere && !redirectFlagged) {
      redirectFlagged = true;
      flag('warn', `Param "${key}" redirects to ${targetHost}.`, 20);
    } else if (notes.includes('base64')) {
      flag('info', `Param "${key}" has Base64 text inside.`, 10);
    }

    params.push({
      index: i++,
      key,
      value,
      isTracker,
      decoded,
      note: notes.join(', '),
      isRedirect: REDIRECT_KEYS.has(kl) || pointsElsewhere,
      pointsElsewhere
    });
  }

  return { params, trackers };
}

function analyzeUrl(raw, opts = {}) {
  const input = raw.trim();
  if (!input) return { error: 'Paste a URL first.' };

  // leave bare schemes like javascript: and data: alone instead of turning them into https://
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input);
  const isOpaque = OPAQUE_SCHEMES.test(input);
  const assumedScheme = !hasScheme && !isOpaque;

  let url;
  try {
    url = new URL(assumedScheme ? `https://${input}` : input);
  } catch {
    return { error: 'That does not look like a valid URL.' };
  }

  const scheme = url.protocol.toLowerCase();
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const flags = [];
  let score = 0;
  const flag = (sev, msg, weight = 0) => {
    flags.push({ sev, msg });
    score += weight;
  };

  if (assumedScheme) flag('info', 'No scheme given, parsed as https://.');

  if (scheme === 'javascript:' || scheme === 'vbscript:') {
    flag('high', `Executable ${scheme} URL. Don't open or paste into the address bar.`, 85);
  } else if (scheme === 'data:') {
    flag('high', 'Inline data: URL can hide HTML or script content.', 60);
  } else if (scheme === 'file:') {
    flag('warn', 'Local file: path from an untrusted link.', 25);
  } else if (scheme === 'http:') {
    flag('warn', 'Plain HTTP (no TLS).', 15);
  } else if (scheme !== 'https:') {
    flag('info', `Uncommon scheme: ${scheme}`, 10);
  }

  let params = [];
  let trackers = 0;
  if (!isOpaque) {
    if (host) checkHost(url, host, flag);
    ({ params, trackers } = inspectParams(url, host, opts.decodeNested !== false, flag));
  }

  if (input.length > 260) {
    flag('info', `Very long URL (${input.length} chars).`, 5);
  }
  if (trackers) {
    flag('info', `Found ${trackers} tracking param${trackers === 1 ? '' : 's'}.`);
  }
  if (!flags.length) {
    flag('ok', 'No common phishing, redirect, or obfuscation flags spotted.');
  }

  const finalScore = Math.min(100, score);
  const verdict = finalScore >= 60
    ? { label: 'high risk', level: 'high' }
    : finalScore >= 30
      ? { label: 'worth double-checking', level: 'med' }
      : { label: finalScore > 0 ? 'low risk' : 'no major flags', level: 'low' };

  return {
    raw: input,
    url,
    isOpaque,
    assumedScheme,
    parts: {
      scheme,
      userinfo: (url.username || url.password) ? `${url.username}${url.password ? ':••••' : ''}` : '',
      host,
      port: url.port,
      path: url.pathname,
      hash: url.hash,
      queryCount: params.length
    },
    params,
    flags,
    score: finalScore,
    verdict
  };
}

function buildCleanUrl(analysis, kept) {
  if (analysis.isOpaque) return analysis.raw;
  const clean = new URL(analysis.url.href);
  clean.search = '';
  analysis.params.forEach((p, i) => {
    if (kept[i]) clean.searchParams.append(p.key, p.value);
  });
  return clean.href;
}

function defangUrl(str) {
  if (!str) return '';
  try {
    const u = new URL(str);
    if (u.hostname) {
      const auth = u.username ? `${u.username}${u.password ? `:${u.password}` : ''}@` : '';
      const port = u.port ? `:${u.port}` : '';
      return `${u.protocol.replace(/^http/i, 'hxxp')}//${auth}${u.hostname.replace(/\./g, '[.]')}${port}${u.pathname}${u.search}${u.hash}`;
    }
  } catch {}
  return str.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

function buildUrlReport(analysis, cleanUrl, kept) {
  return {
    tool: 'LinkSieve',
    checkedAt: new Date().toISOString(),
    input: analysis.raw,
    cleanUrl,
    defanged: defangUrl(cleanUrl),
    score: analysis.score,
    verdict: analysis.verdict.label,
    parts: analysis.parts,
    flags: analysis.flags,
    params: analysis.params.map((p, i) => ({
      key: p.key,
      value: p.value,
      decoded: p.decoded || undefined,
      note: p.note || undefined,
      tracker: p.isTracker,
      kept: !!kept[i]
    }))
  };
}
