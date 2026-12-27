const $ = (id) => document.getElementById(id);

const urlInput = $('urlInput');
const urlStatus = $('urlStatus');
const urlResults = $('urlResults');
const jwtInput = $('jwtInput');
const jwtStatus = $('jwtStatus');
const jwtResults = $('jwtResults');
const peelInput = $('peelInput');
const peelStatus = $('peelStatus');
const peelSteps = $('peelSteps');
const entropyInput = $('entropyInput');

const tabs = [...document.querySelectorAll('.tab')];
const panels = {
  url: $('panel-url'),
  jwt: $('panel-jwt'),
  payload: $('panel-payload')
};

const pools = [
  ['lower', 'a-z'],
  ['upper', 'A-Z'],
  ['digits', '0-9'],
  ['symbols', 'symbols'],
  ['unicode', 'unicode']
];

let tab = 'url';
let lastUrl = null;
let keep = [];
let urlHistory = [];
let currentJwt = '';

function setStatus(el, msg, tone) {
  el.textContent = msg;
  el.className = tone ? `status-bar ${tone}` : 'status-bar';
}

function showFlags(list, items) {
  list.replaceChildren();
  items.forEach((f) => {
    const li = document.createElement('li');
    li.className = `sev-${f.sev}`;
    li.textContent = f.msg;
    list.appendChild(li);
  });
}

function showKv(dl, rows) {
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement('dt');
    const dd = document.createElement('dd');
    dt.textContent = k;
    dd.textContent = v;
    dl.append(dt, dd);
  }
}

function copy(text, btn) {
  if (!text || !navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(() => {
    if (!btn) return;
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    clearTimeout(btn._copyTimer);
    btn.textContent = 'Copied';
    btn.classList.add('done');
    btn._copyTimer = setTimeout(() => {
      btn.textContent = btn.dataset.label;
      btn.classList.remove('done');
    }, 1200);
  }).catch((err) => {
    console.warn('copy failed:', err);
  });
}

function setTheme(dark) {
  if (dark) {
    document.documentElement.dataset.theme = 'dark';
    $('themeBtn').textContent = 'Light';
  } else {
    delete document.documentElement.dataset.theme;
    $('themeBtn').textContent = 'Dark';
  }
}

function openTab(name) {
  if (!panels[name]) return;
  tab = name;
  for (const btn of tabs) {
    const active = btn.dataset.tab === name;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  }
  for (const key in panels) {
    panels[key].classList.toggle('active', key === name);
  }
}

// --- URL tab ---

function calcKept(params) {
  if ($('stripAllParams').checked) return params.map(() => false);
  if ($('stripTrackers').checked) return params.map((p) => !p.isTracker);
  return params.map(() => true);
}

function refreshCleanUrl() {
  if (!lastUrl) return;
  $('cleanUrlOut').value = buildCleanUrl(lastUrl, keep);

  const total = lastUrl.params.length;
  const dropped = keep.filter((k) => !k).length;
  let note = 'No query params to strip.';
  if (dropped) {
    note = `Removed ${dropped} of ${total} query param${total === 1 ? '' : 's'}.`;
  } else if (total) {
    note = `Keeping all ${total} query param${total === 1 ? '' : 's'}.`;
  }
  if ($('defangCopy').checked) note += ' Copy will defang (hxxps / [.]).';
  $('removedNote').textContent = note;
}

function drawParams(params) {
  const body = $('paramsBody');
  body.replaceChildren();
  $('paramsTable').classList.toggle('hidden', !params.length);
  $('noParamsNote').classList.toggle('hidden', params.length > 0);

  for (let i = 0; i < params.length; i++) {
    const p = params[i];
    const tr = document.createElement('tr');
    if (!keep[i]) tr.className = 'dropped';

    const kTd = document.createElement('td');
    const code = document.createElement('code');
    code.textContent = p.key;
    kTd.appendChild(code);

    const vTd = document.createElement('td');
    vTd.textContent = p.value || '(empty)';

    const noteTd = document.createElement('td');
    const addTag = (txt) => {
      const span = document.createElement('span');
      span.className = 'param-tag';
      span.textContent = txt;
      noteTd.appendChild(span);
    };
    if (p.isTracker) addTag('tracker');
    if (p.isRedirect) addTag(p.pointsElsewhere ? 'external redirect' : 'redirect');
    if (p.decoded) {
      const dec = document.createElement('div');
      dec.textContent = p.decoded;
      noteTd.appendChild(dec);
    }
    if (p.note) {
      const meta = document.createElement('span');
      meta.className = 'meta';
      meta.textContent = p.note;
      noteTd.appendChild(meta);
    }
    if (!noteTd.childNodes.length) noteTd.textContent = '-';

    const cbTd = document.createElement('td');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = keep[i];
    cb.setAttribute('aria-label', `Keep ${p.key}`);
    cb.onchange = () => {
      keep[i] = cb.checked;
      tr.classList.toggle('dropped', !cb.checked);
      refreshCleanUrl();
    };
    cbTd.appendChild(cb);

    tr.append(kTd, vTd, noteTd, cbTd);
    body.appendChild(tr);
  }
}

function drawHistory() {
  const list = $('urlHistoryList');
  list.replaceChildren();
  $('urlHistory').classList.toggle('hidden', !urlHistory.length);

  for (const item of urlHistory) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    const preview = item.raw.length > 90 ? `${item.raw.slice(0, 87)}...` : item.raw;
    btn.textContent = `[${item.score}] ${preview}`;
    btn.onclick = () => {
      urlInput.value = item.raw;
      checkUrl(false);
    };
    li.appendChild(btn);
    list.appendChild(li);
  }
}

function checkUrl(save = true) {
  const res = analyzeUrl(urlInput.value, { decodeNested: $('decodeNested').checked });
  if (res.error) {
    lastUrl = null;
    keep = [];
    urlResults.classList.add('hidden');
    setStatus(urlStatus, res.error, 'err');
    return;
  }

  lastUrl = res;
  keep = calcKept(res.params);

  const pill = $('urlScore');
  pill.textContent = `${res.score} / 100`;
  pill.className = res.verdict.level === 'low' ? 'score-pill' : `score-pill ${res.verdict.level}`;
  $('urlVerdict').textContent = res.verdict.label;
  showFlags($('urlFlags'), res.flags);

  const rows = [['scheme', res.parts.scheme]];
  for (const field of ['userinfo', 'host', 'port', 'path', 'hash']) {
    if (res.parts[field]) rows.push([field, res.parts[field]]);
  }
  rows.push(['query params', String(res.parts.queryCount)]);
  showKv($('urlParts'), rows);

  drawParams(res.params);
  refreshCleanUrl();
  urlResults.classList.remove('hidden');

  const tone = res.verdict.level === 'high' ? 'err' : res.verdict.level === 'med' ? 'warn' : 'ok';
  setStatus(urlStatus, `Checked — score ${res.score}/100 (${res.verdict.label}).`, tone);

  if (save) {
    urlHistory = urlHistory.filter((h) => h.raw !== res.raw);
    urlHistory.unshift({ raw: res.raw, score: res.score });
    if (urlHistory.length > 8) urlHistory.length = 8;
    drawHistory();
  }
}

// --- JWT tab ---

function runJwt() {
  $('hs256Status').textContent = '';
  const res = decodeJwt(jwtInput.value);
  if (res.error) {
    currentJwt = '';
    jwtResults.classList.add('hidden');
    setStatus(jwtStatus, res.error, 'err');
    return;
  }

  currentJwt = res.token;
  showFlags($('jwtFlags'), res.flags);
  $('jwtHeaderOut').textContent = JSON.stringify(res.header, null, 2);
  $('jwtPayloadOut').textContent = JSON.stringify(res.payload, null, 2);
  $('jwtSigOut').textContent = res.signature || '(empty)';

  const times = res.times.length
    ? res.times.map((t) => [t.label, t.value])
    : [['timestamps', 'No iat, nbf, or exp claims present.']];
  showKv($('jwtTimes'), times);

  jwtResults.classList.remove('hidden');
  const tone = res.flags.some((f) => f.sev === 'high')
    ? 'err'
    : res.flags.some((f) => f.sev === 'warn') ? 'warn' : 'ok';
  setStatus(jwtStatus, `Decoded (${res.alg || 'no alg'}). Signature not verified yet.`, tone);
}

async function checkHs256() {
  const token = currentJwt || jwtInput.value;
  const out = $('hs256Status');
  if (!token.trim()) {
    out.textContent = 'Decode a JWT first.';
    return;
  }
  try {
    const res = await verifyHs256(token, $('hs256Secret').value);
    if (!res.ok) {
      out.textContent = res.error;
      return;
    }
    out.textContent = res.valid
      ? 'Valid HS256 signature for this secret.'
      : 'Signature mismatch — secret does not match this token.';
  } catch (err) {
    out.textContent = 'Verification failed in Web Crypto.';
    console.warn(err);
  }
}

// --- Payload & entropy tab ---

function runPeel(once) {
  const raw = peelInput.value;
  if (!raw.trim()) {
    peelSteps.replaceChildren();
    setStatus(peelStatus, 'Paste an encoded string first.', 'err');
    return;
  }

  const steps = once ? [peelStep(raw)].filter(Boolean) : peelAll(raw);
  peelSteps.replaceChildren();
  if (!steps.length) {
    setStatus(peelStatus, 'No URL, HTML entity, Unicode, Hex, or Base64 layer detected.', 'warn');
    return;
  }

  steps.forEach((step, idx) => {
    const card = document.createElement('div');
    card.className = 'step-card';

    const head = document.createElement('div');
    head.className = 'step-head';
    const title = document.createElement('span');
    title.textContent = `step ${idx + 1}: ${step.kind}`;

    const btns = document.createElement('div');
    const useBtn = document.createElement('button');
    useBtn.type = 'button';
    useBtn.className = 'mini-btn';
    useBtn.textContent = 'Use';
    useBtn.onclick = () => {
      peelInput.value = step.value;
      peelSteps.replaceChildren();
      setStatus(peelStatus, `Loaded step ${idx + 1} output into input.`);
    };

    const cpBtn = document.createElement('button');
    cpBtn.type = 'button';
    cpBtn.className = 'mini-btn';
    cpBtn.textContent = 'Copy';
    cpBtn.onclick = () => copy(step.value, cpBtn);

    btns.append(useBtn, cpBtn);
    head.append(title, btns);

    const body = document.createElement('pre');
    body.className = 'step-body';
    body.textContent = step.value;
    card.append(head, body);
    peelSteps.appendChild(card);
  });

  const label = once ? 'Peeled 1 layer' : `Peeled ${steps.length} layer${steps.length === 1 ? '' : 's'}`;
  setStatus(peelStatus, `${label} (${steps.map((s) => s.kind).join(' -> ')}).`, 'ok');
}

function updateEntropy() {
  const res = measureEntropy(entropyInput.value);
  const bar = $('entropyBar');
  bar.className = res.tone ? `meter-fill ${res.tone}` : 'meter-fill';
  bar.style.setProperty('--w', `${res.pct}%`);

  const badges = $('poolBadges');
  badges.replaceChildren();
  for (const [key, label] of pools) {
    const li = document.createElement('li');
    li.className = res.pools[key] ? 'pool-chip on' : 'pool-chip';
    li.textContent = label;
    badges.appendChild(li);
  }

  const rows = [
    ['length', String(res.length)],
    ['unique chars', String(res.unique)],
    ['char pool', res.poolSize ? `${res.poolSize} possible` : '-'],
    ['entropy', res.length ? `${res.bits} bits (${res.label})` : 'empty'],
    ['est. crack', res.crackTime]
  ];
  if (res.note) rows.push(['note', res.note]);
  showKv($('entropyOut'), rows);
}

// --- Wiring ---

let savedTheme = null;
try {
  savedTheme = localStorage.getItem('linksieve-theme');
} catch (err) {
  console.warn('localStorage blocked:', err);
}
setTheme(savedTheme ? savedTheme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches);

$('themeBtn').onclick = () => {
  const dark = document.documentElement.dataset.theme !== 'dark';
  setTheme(dark);
  try {
    localStorage.setItem('linksieve-theme', dark ? 'dark' : 'light');
  } catch (err) {
    console.warn('localStorage blocked:', err);
  }
};

tabs.forEach((btn) => {
  btn.onclick = () => openTab(btn.dataset.tab);
});

$('urlAnalyzeBtn').onclick = () => checkUrl(true);
$('urlSampleBtn').onclick = () => {
  urlInput.value = URL_SAMPLES[$('urlSampleSel').value] || URL_SAMPLES.lookalike;
  checkUrl(true);
};
$('urlClearBtn').onclick = () => {
  lastUrl = null;
  keep = [];
  urlInput.value = '';
  urlResults.classList.add('hidden');
  setStatus(urlStatus, 'Paste a URL above and click Analyze.');
};
$('copyCleanBtn').onclick = () => {
  const out = $('cleanUrlOut').value;
  if (!out) return;
  copy($('defangCopy').checked ? defangUrl(out) : out, $('copyCleanBtn'));
};
$('exportUrlJsonBtn').onclick = () => {
  if (!lastUrl) return;
  const clean = buildCleanUrl(lastUrl, keep);
  const blob = new Blob([JSON.stringify(buildUrlReport(lastUrl, clean, keep), null, 2)], { type: 'application/json' });
  const href = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = href;
  a.download = 'linksieve-url-report.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 500);
};

for (const id of ['stripTrackers', 'stripAllParams']) {
  $(id).onchange = () => {
    if (!lastUrl) return;
    keep = calcKept(lastUrl.params);
    drawParams(lastUrl.params);
    refreshCleanUrl();
  };
}
$('decodeNested').onchange = () => {
  if (lastUrl) checkUrl(false);
};
$('defangCopy').onchange = refreshCleanUrl;
$('clearHistoryBtn').onclick = () => {
  urlHistory = [];
  drawHistory();
};

$('jwtDecodeBtn').onclick = runJwt;
$('jwtSampleBtn').onclick = async () => {
  try {
    jwtInput.value = await buildSampleJwt($('jwtSampleSel').value);
    $('hs256Secret').value = '';
    runJwt();
  } catch (err) {
    setStatus(jwtStatus, 'Could not build sample JWT in this browser.', 'err');
    console.warn(err);
  }
};
$('jwtClearBtn').onclick = () => {
  currentJwt = '';
  jwtInput.value = '';
  $('hs256Secret').value = '';
  $('hs256Status').textContent = '';
  jwtResults.classList.add('hidden');
  setStatus(jwtStatus, 'Paste a three-part JWT to inspect header and claims.');
};
$('copyJwtHeader').onclick = () => copy($('jwtHeaderOut').textContent, $('copyJwtHeader'));
$('copyJwtPayload').onclick = () => copy($('jwtPayloadOut').textContent, $('copyJwtPayload'));
$('hs256VerifyBtn').onclick = checkHs256;

$('peelAutoBtn').onclick = () => runPeel(false);
$('peelOnceBtn').onclick = () => runPeel(true);
$('peelSampleBtn').onclick = () => {
  peelInput.value = PEEL_SAMPLE;
  runPeel(false);
};
$('peelClearBtn').onclick = () => {
  peelInput.value = '';
  peelSteps.replaceChildren();
  setStatus(peelStatus, 'Paste an encoded string to peel layers locally.');
};

const encoders = [
  ['encUrlBtn', 'url', 'URL percent'],
  ['encB64Btn', 'b64', 'Base64'],
  ['encHexBtn', 'hex', 'Hex'],
  ['encHtmlBtn', 'html', 'HTML entities'],
  ['encRot13Btn', 'rot13', 'ROT13']
];
for (const [id, kind, label] of encoders) {
  $(id).onclick = () => {
    if (!peelInput.value) {
      setStatus(peelStatus, 'Type or paste text first to encode it.', 'err');
      return;
    }
    peelInput.value = encodePayload(peelInput.value, kind);
    peelSteps.replaceChildren();
    setStatus(peelStatus, `Encoded as ${label}.`, 'ok');
  };
}

entropyInput.addEventListener('input', updateEntropy);
$('toggleEntropyVis').onclick = () => {
  const hide = entropyInput.type === 'text';
  entropyInput.type = hide ? 'password' : 'text';
  $('toggleEntropyVis').textContent = hide ? 'Show' : 'Hide';
};

document.addEventListener('keydown', (e) => {
  const active = document.activeElement;
  const typing = active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName);

  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    if (tab === 'url') checkUrl(true);
    else if (tab === 'jwt') runJwt();
    else runPeel(false);
    return;
  }

  if (e.key === 'Escape') {
    if (active === entropyInput) {
      entropyInput.value = '';
      updateEntropy();
    } else if (active === $('hs256Secret')) {
      $('hs256Secret').value = '';
      $('hs256Status').textContent = '';
    } else if (tab === 'url') {
      $('urlClearBtn').click();
    } else if (tab === 'jwt') {
      $('jwtClearBtn').click();
    } else {
      $('peelClearBtn').click();
    }
    return;
  }

  if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === '1') openTab('url');
  else if (e.key === '2') openTab('jwt');
  else if (e.key === '3') openTab('payload');
  else if (e.key === 't' || e.key === 'T') $('themeBtn').click();
});

updateEntropy();
