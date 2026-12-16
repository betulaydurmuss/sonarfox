// sonarfox panel: hash-routed pages over the JSON API, refreshed when the
// server says a capture changed.
import { radar, famColor } from './radar.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');
const tip = $('#tip');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('sonarfox.capture') || '',
  view: null,
  viewKey: '',
  known: null,
  hostsUI: { q: '', family: '', verdict: '', sort: 'addr', dir: 1 },
  fpUI: { unmatched: false, open: new Set() },
  hostPick: {},
  sigs: null,
  tryText: '',
  tryResult: null,
};

// --- small DOM helper; text is always set as text ---------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') {
      // Through the CSSOM: the page's CSP refuses style attributes.
      for (const decl of v.split(';')) {
        const i = decl.indexOf(':');
        if (i > 0) el.style.setProperty(decl.slice(0, i).trim(), decl.slice(i + 1).trim());
      }
    }
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API ---------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

function current() {
  return state.captures.find((c) => c.id === state.cid) || null;
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

// --- formatting ----------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');

function fmtDur(ms) {
  if (!(ms > 0)) return '0 s';
  const s = ms / 1000;
  if (s < 1) return `${Math.round(ms)} ms`;
  if (s < 60) return `${s.toFixed(1)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  if (s < 172800) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

function clock(iso) {
  const d = new Date(iso);
  return d.toISOString().slice(11, 19);
}

function sinceStart(iso) {
  const c = current();
  if (!c || !c.stats.first) return '';
  return fmtDur(Date.parse(iso) - Date.parse(c.stats.first));
}

const VERDICT = { match: 'match', fuzzy: 'close', unknown: 'unknown' };
const ROLE = { client: 'opens connections', server: 'answers', both: 'opens and answers' };

function verdictPill(v, score) {
  const text = v === 'unknown' ? 'no signature' : `${VERDICT[v]} · ${score}`;
  return h('span', { class: `pill ${v}` }, text);
}

function famLabel(id) {
  const f = (state.view && state.view.summary.families.find((x) => x.id === id)) || null;
  return f ? f.label : id;
}

function fam(id) {
  return h('span', { class: 'fam' }, h('span', { class: 'dot' + (id === 'unknown' ? ' hollow' : ''), style: `background:${famColor(id)}` }), famLabel(id));
}

function meter(r) {
  if (r.verdict === 'unknown') return h('span', { class: 'muted' }, '–');
  return h('span', { class: `meter ${r.verdict}` }, h('i', {}, h('b', { style: `width:${r.score}%` })), String(r.score));
}

function ports(r) {
  if (!r.ports.length) return h('span', { class: 'muted' }, ROLE[r.role]);
  const shown = r.ports.slice(0, 4).join(', ') + (r.ports.length > 4 ? ' …' : '');
  return h('span', {}, h('span', { class: 'muted' }, r.role === 'both' ? 'both · ' : 'ports '), h('span', { class: 'mono' }, shown));
}

function showTip(e, ...lines) {
  tip.replaceChildren(...lines);
  tip.hidden = false;
  const pad = 14;
  const w = tip.offsetWidth;
  const ht = tip.offsetHeight;
  let x = e.clientX + pad;
  let y = e.clientY + pad;
  if (x + w > innerWidth - 8) x = e.clientX - w - pad;
  if (y + ht > innerHeight - 8) y = e.clientY - ht - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}

function head(title, sub, ...right) {
  return h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null), right.length ? h('div', {}, right) : null);
}

function noCapture() {
  page.replaceChildren(head('No capture loaded', 'Start sonarfox with a capture file, -demo, or upload one on the Captures page.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to captures')));
}

// --- sidebar -------------------------------------------------------------
function renderSide() {
  const pick = $('#capture-pick');
  pick.replaceChildren(...state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, c.name)));
  pick.disabled = state.captures.length === 0;
  const c = current();
  const line = $('#capture-line');
  line.replaceChildren();
  if (c) {
    if (c.live) line.append(h('span', { class: 'live-dot', title: 'still reading' }));
    line.append(`${num(c.stats.hosts)} hosts · ${num(c.stats.frames)} frames`);
    if (c.live) line.append(' · live');
    if (c.error) line.append(h('span', { style: 'color:var(--bad)' }, ' · stopped early'));
  } else {
    line.append('No capture loaded.');
  }
}

$('#capture-pick').addEventListener('change', (e) => {
  state.cid = e.target.value;
  state.known = null;
  sessionStorage.setItem('sonarfox.capture', state.cid);
  renderSide();
  route();
});

function setNav(name) {
  for (const a of document.querySelectorAll('nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

// --- radar ---------------------------------------------------------------
async function radarPage() {
  setNav('radar');
  const v = await view();
  if (!v) return noCapture();
  const s = v.summary;
  const rows = v.rows;
  const known = rows.filter((r) => r.verdict !== 'unknown').length;
  const flagged = rows.filter((r) => r.worst === 'bad' || r.worst === 'warn');
  const fresh = new Set();
  if (state.known) for (const r of rows) if (!state.known.has(r.addr)) fresh.add(r.addr);
  state.known = new Set(rows.map((r) => r.addr));

  const st = v.info.stats;
  const numbers = h('div', { class: 'numbers' },
    h('div', {}, h('b', {}, num(s.hosts)), h('span', {}, 'hosts')),
    h('div', {}, h('b', {}, s.hosts ? `${Math.round((known / s.hosts) * 100)}%` : '–'), h('span', {}, 'identified')),
    h('div', {}, h('b', {}, num(s.fingerprints)), h('span', {}, 'distinct fingerprints')),
    h('div', {}, h('b', {}, num(st.syn + st.synack)), h('span', {}, 'SYN and SYN+ACK packets')),
    h('div', { class: flagged.length ? 'accent' : '' }, h('b', {}, num(flagged.length)), h('span', {}, 'worth a look')));

  const families = s.families;
  const chart = radar(families, rows, {
    fresh,
    onPick: (addr) => { location.hash = `#/host/${addr}`; },
    onHover: (r, e) => {
      if (!r) { tip.hidden = true; return; }
      showTip(e, h('span', { class: 'mono' }, r.addr), h('div', {}, r.name), h('small', {}, `${r.hops} hops · ${r.verdict === 'unknown' ? 'no signature' : `${VERDICT[r.verdict]} ${r.score}`}`));
    },
  });

  const max = Math.max(1, ...families.map((f) => f.count));
  const famList = h('ul', { class: 'fam-list' }, families.map((f) => h('li', { class: f.count ? '' : 'zero' },
    h('span', { class: 'dot' + (f.id === 'unknown' ? ' hollow' : ''), style: `background:${famColor(f.id)}` }),
    f.count ? h('a', { href: `#/hosts?family=${f.id}`, style: 'text-decoration:none' }, f.label) : f.label,
    h('span', { class: 'count' }, f.count),
    h('span', { class: 'bar' }, h('i', { style: `width:${(f.count / max) * 100}%;background:${famColor(f.id)}` })))));

  const look = flagged.slice().sort((a, b) => (a.worst === b.worst ? 0 : a.worst === 'bad' ? -1 : 1)).slice(0, 6);
  const recent = rows.slice().sort((a, b) => Date.parse(b.first) - Date.parse(a.first)).slice(0, 6);
  const item = (r, line2) => h('li', {}, h('a', { href: `#/host/${r.addr}` }, h('span', { class: 'mono' }, r.addr), ' ', h('span', {}, r.name), h('span', { class: 'line2' }, line2)));

  page.replaceChildren(
    head('Radar', `${v.info.name} · ${fmtDur(Date.parse(st.last) - Date.parse(st.first))} of traffic${v.info.live ? ' · still reading' : ''}`),
    numbers,
    h('div', { class: 'radar-grid' },
      h('div', { class: 'radar-wrap' }, chart, h('p', { class: 'radar-note' }, 'Distance from the capture point in hops · colour is the family · hollow means a close match, dashed means no signature · a red ring marks a host to check')),
      h('div', {},
        h('section', {}, h('h2', {}, 'Families', h('small', {}, `${num(s.hosts)} hosts`)), famList),
        h('section', {}, h('h2', {}, 'Worth a look', h('small', {}, flagged.length ? `${flagged.length}` : '')),
          look.length ? h('ul', { class: 'mini-list' }, look.map((r) => item(r, h('span', {}, h('span', { class: `pill ${r.worst}` }, r.worst), ' ', `${r.notes} note${r.notes === 1 ? '' : 's'}`)))) : h('p', { class: 'muted' }, 'Nothing unusual so far.')),
        h('section', {}, h('h2', {}, 'Newest hosts'),
          h('ul', { class: 'mini-list' }, recent.map((r) => item(r, `first seen ${sinceStart(r.first)} in`)))))));
}

// --- hosts ---------------------------------------------------------------
const COLS = [
  { key: 'addr', label: 'Host' },
  { key: 'name', label: 'System' },
  { key: 'family', label: 'Family' },
  { key: 'score', label: 'Match', num: true },
  { key: 'hops', label: 'Hops', num: true },
  { key: 'link', label: 'Link' },
  { key: 'role', label: 'Role' },
  { key: 'notes', label: 'Notes' },
];

function addrKey(a) {
  if (a.includes(':')) return '2' + a;
  return '1' + a.split('.').map((x) => x.padStart(3, '0')).join('.');
}

async function hostsPage() {
  setNav('hosts');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.hostsUI;
  const params = new URLSearchParams((location.hash.split('?')[1]) || '');
  if (params.has('family')) {
    ui.family = params.get('family');
    history.replaceState(null, '', '#/hosts');
  }
  const draw = () => {
    const q = ui.q.trim().toLowerCase();
    let rows = v.rows.filter((r) => (!ui.family || r.family === ui.family) && (!ui.verdict || r.verdict === ui.verdict)
      && (!q || r.addr.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || (r.link || '').toLowerCase().includes(q) || r.ports.some((p) => String(p) === q)));
    const val = (r) => {
      switch (ui.sort) {
        case 'addr': return addrKey(r.addr);
        case 'notes': return ({ bad: 3, warn: 2, info: 1 })[r.worst] || 0;
        case 'role': return r.role + r.ports.join(',');
        default: return r[ui.sort];
      }
    };
    rows = rows.slice().sort((a, b) => {
      const x = val(a); const y = val(b);
      return (x < y ? -1 : x > y ? 1 : addrKey(a.addr) < addrKey(b.addr) ? -1 : 1) * ui.dir;
    });
    const thead = h('tr', {}, COLS.map((c) => h('th', {
      class: 'sortable' + (c.num ? ' num' : ''),
      'aria-sort': ui.sort === c.key ? (ui.dir > 0 ? 'ascending' : 'descending') : null,
      onclick: () => { if (ui.sort === c.key) ui.dir = -ui.dir; else { ui.sort = c.key; ui.dir = c.num || c.key === 'notes' ? -1 : 1; } draw(); },
    }, c.label)));
    const body = rows.map((r) => h('tr', { class: 'link', onclick: () => { location.hash = `#/host/${r.addr}`; } },
      h('td', {}, h('a', { class: 'mono', href: `#/host/${r.addr}`, style: 'text-decoration:none' }, r.addr)),
      h('td', {}, r.name),
      h('td', {}, fam(r.family)),
      h('td', { class: 'num' }, meter(r)),
      h('td', { class: 'num' }, String(r.hops)),
      h('td', {}, r.link || h('span', { class: 'muted' }, '–')),
      h('td', {}, ports(r)),
      h('td', {}, r.worst && r.worst !== 'info' ? h('span', { class: `pill ${r.worst}` }, r.worst) : h('span', { class: 'muted' }, r.notes ? `${r.notes} info` : '–'))));
    table.replaceChildren(h('thead', {}, thead), h('tbody', {}, body));
    count.textContent = `${rows.length} of ${v.rows.length}`;
    for (const b of chips.querySelectorAll('.chip')) b.setAttribute('aria-pressed', String(b.dataset.f === ui.family));
    empty.hidden = rows.length > 0;
  };
  const table = h('table', {});
  const count = h('span', { class: 'muted' });
  const empty = h('p', { class: 'empty', hidden: true }, 'No host matches these filters.');
  const fams = v.summary.families.filter((f) => f.count);
  const chips = h('div', { class: 'chips' },
    h('button', { class: 'chip', 'data-f': '', onclick: () => { ui.family = ''; draw(); } }, 'All'),
    fams.map((f) => h('button', { class: 'chip', 'data-f': f.id, onclick: () => { ui.family = ui.family === f.id ? '' : f.id; draw(); } },
      h('span', { class: 'dot' + (f.id === 'unknown' ? ' hollow' : ''), style: `background:${famColor(f.id)}` }), f.label, h('span', { class: 'count' }, f.count))));
  const search = h('input', { class: 'search', type: 'search', placeholder: 'Address, system, link or port', value: ui.q, 'aria-label': 'Filter hosts',
    oninput: (e) => { ui.q = e.target.value; draw(); } });
  const verdict = h('select', { class: 'search', style: 'width:auto', 'aria-label': 'Verdict', onchange: (e) => { ui.verdict = e.target.value; draw(); } },
    [['', 'Any verdict'], ['match', 'Match'], ['fuzzy', 'Close'], ['unknown', 'No signature']].map(([val, label]) => h('option', { value: val, selected: ui.verdict === val }, label)));
  page.replaceChildren(head('Hosts', 'Every address that opened or answered a TCP connection.', count),
    h('div', { class: 'toolbar' }, search, verdict), h('div', { class: 'toolbar' }, chips),
    h('div', { class: 'table-wrap' }, table), empty);
  draw();
}

// --- host ----------------------------------------------------------------
function weights(checks) {
  return h('div', { class: 'weights', 'aria-hidden': 'true' }, checks.filter((c) => c.weight > 0).map((c) => h('i', {
    class: c.ok ? 'ok' : c.points > 0 ? 'half' : '',
    style: `flex:${c.weight}`, title: `${c.field}: ${c.points} of ${c.weight}`,
  })));
}

function mark(c) {
  if (c.weight === 0) return h('span', { class: 'mk any', title: 'left open' }, '·');
  if (c.ok) return h('span', { class: 'mk yes', title: 'fits' }, '✓');
  if (c.points > 0) return h('span', { class: 'mk part', title: 'partly fits' }, '~');
  return h('span', { class: 'mk no', title: 'does not fit' }, '✕');
}

function whyTable(result) {
  const cands = result.candidates || [];
  if (!cands.length) return h('p', { class: 'muted' }, 'No signature of this kind and IP version.');
  return h('div', { class: 'table-wrap' }, h('table', { class: 'why' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Field'), h('th', {}, 'Seen'),
      cands.map((c, i) => h('th', { class: i === 0 ? 'best' : '' }, c.name, h('div', { style: 'font-weight:500;color:var(--muted)' }, `${c.score} of 100`), weights(c.checks))))),
    h('tbody', {}, cands[0].checks.map((ch, row) => h('tr', {},
      h('td', {}, ch.field, h('span', { class: 'muted' }, ` · ${ch.weight || '–'}`)),
      h('td', { class: 'seen' }, ch.got),
      cands.map((c, i) => {
        const x = c.checks[row];
        return h('td', { class: 'cell' + (i === 0 ? ' best' : '') }, mark(x), x.want);
      }))))));
}

function tokens(key) {
  const parts = key.split(' ');
  return h('div', { class: 'tokens' }, parts.map((p, i) => h('span', { class: i === 0 ? 'kind' : '' }, p)));
}

async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Select and copy';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
}

async function hostPage(addr) {
  setNav('hosts');
  const c = current();
  if (!c) return noCapture();
  let host;
  try {
    host = await api(`/api/captures/${c.id}/hosts/${encodeURIComponent(addr)}`);
  } catch (e) {
    if (e instanceof Unauthorized) throw e;
    page.replaceChildren(h('a', { class: 'back', href: '#/hosts' }, '← Hosts'), head('Host not found', `${addr} did not open or answer a connection in ${c.name}.`));
    return;
  }
  await view();
  const g = host.guess;
  const first = Date.parse(host.first);
  const last = Date.parse(host.last);
  const sights = host.sightings;
  let pick = state.hostPick[addr];
  if (pick == null || pick >= sights.length) {
    pick = 0;
    sights.forEach((s, i) => { if (s.result.candidates && s.result.candidates.length && (!sights[pick].result.candidates.length || s.result.candidates[0].score > sights[pick].result.candidates[0].score)) pick = i; });
  }
  const clk = host.clock;
  const fact = (label, value, small) => h('div', {}, h('dt', {}, label), h('dd', {}, value, small ? h('small', {}, small) : null));
  const listen = host.listening.map((p) => `${p.port}`).join(', ');
  const facts = h('dl', { class: 'facts' },
    fact('Family', fam(g.family)),
    fact('Distance', `${g.hops} hop${g.hops === 1 ? '' : 's'}`, `TTL starts at ${sights.length ? sights[pick].fp.initTTL : '–'}`),
    fact('Path', g.link && g.link.mtu ? `MTU ${g.link.mtu}` : '–', g.link && g.link.name ? g.link.name : 'no MSS option'),
    fact('Role', ROLE[host.synacks && host.syns ? 'both' : host.synacks ? 'server' : 'client'], listen ? `answered on ${listen}` : `${host.targets} destination${host.targets === 1 ? '' : 's'}`),
    fact('Timestamp clock', clk.hz ? `${clk.hz} Hz` : clk.rate ? `${clk.rate.toFixed(1)} /s` : '–', clk.hz ? `counter implies ${fmtDur(clk.uptime / 1e6)} up` : clk.rate ? 'near no common rate' : 'no timestamps to measure'),
    fact('Seen', `${clock(host.first)} – ${clock(host.last)}`, fmtDur(last - first)),
    fact('Packets', num(host.packets), `${host.syns} SYN · ${host.synacks} SYN+ACK`),
    fact('Fingerprints', String(sights.length), sights.length > 1 ? 'more than one stack or setting' : 'one consistent stack'));

  const notes = host.notes.length ? h('section', {}, h('h2', {}, 'Notes'), h('ul', { class: 'notes' }, host.notes.map((n) => h('li', { class: n.level }, h('span', { class: `pill ${n.level}` }, n.level), h('span', {}, n.text))))) : null;

  const tabs = sights.length > 1 ? h('div', { class: 'tabs' }, sights.map((s, i) => h('button', {
    'aria-pressed': String(i === pick), onclick: () => { state.hostPick[addr] = i; hostPage(addr); },
  }, `${s.fp.kind} · ${s.result.candidates && s.result.candidates.length ? s.result.candidates[0].name : 'unknown'}`))) : null;

  const list = h('ul', { class: 'fp-list' }, sights.map((s) => {
    const btn = h('button', { class: 'btn small', onclick: (e) => copyText(e.currentTarget, s.key) }, 'Copy');
    return h('li', {}, h('div', { class: 'fp-top' }, tokens(s.key), btn),
      h('div', { class: 'fp-meta' }, `${s.count}× · ${clock(s.first)}–${clock(s.last)} · ${s.fp.kind === 'syn' ? 'to' : 'answering'} `, h('span', { class: 'mono' }, s.fp.kind === 'syn' ? s.peer : s.peer.replace(/:\d+$/, '')), s.fp.kind === 'synack' ? ` from port ${s.port}` : ''));
  }));

  page.replaceChildren(
    h('a', { class: 'back', href: '#/hosts' }, '← Hosts'),
    h('div', { class: 'host-head' },
      h('div', {}, h('h1', {}, host.addr), h('p', { class: 'system' }, h('span', {}, g.name), verdictPill(g.verdict, g.score))),
      g.verdict !== 'unknown' ? h('div', { class: 'score-big' }, h('b', {}, String(g.score)), h('span', {}, `of 100, from its ${g.from === 'syn' ? 'SYN' : 'SYN+ACK'}`)) : null),
    facts,
    notes,
    h('section', {}, h('h2', {}, 'Why this answer', h('small', {}, 'each field against the closest signatures')), tabs,
      sights.length ? [tokens(sights[pick].key), h('div', { style: 'height:12px' }), whyTable(sights[pick].result)] : h('p', { class: 'muted' }, 'No opening packet was kept.')),
    h('section', {}, h('h2', {}, 'Fingerprints', h('small', {}, `${sights.length}`)), list));
}

// --- fingerprints ----------------------------------------------------------
async function fingerprintsPage() {
  setNav('fingerprints');
  const c = current();
  if (!c) return noCapture();
  await view();
  const fps = await api(`/api/captures/${c.id}/fingerprints`);
  const ui = state.fpUI;
  const shown = fps.filter((f) => !ui.unmatched || f.result.verdict !== 'match');
  const unmatched = fps.filter((f) => f.result.verdict !== 'match').length;
  const toggle = h('label', { class: 'toggle' }, h('input', { type: 'checkbox', checked: ui.unmatched, onchange: (e) => { ui.unmatched = e.target.checked; fingerprintsPage(); } }), `Only without a confident match (${unmatched})`);
  const list = h('ul', { class: 'fp-list' }, shown.map((f) => {
    const best = f.result.candidates && f.result.candidates[0];
    const open = ui.open.has(f.key);
    const hosts = f.hosts.map((a, i) => [i ? ', ' : '', h('a', { class: 'mono', href: `#/host/${a}` }, a)]);
    const more = f.more ? ` and ${f.more} more` : '';
    const copy = h('button', { class: 'btn small', onclick: (e) => copyText(e.currentTarget, f.suggest) }, 'Copy');
    return h('li', {},
      h('div', { class: 'fp-top' }, tokens(f.key),
        h('div', { class: 'fp-side' }, f.result.verdict === 'unknown' || !best
          ? [h('span', { class: 'name' }, 'No signature'), best ? `closest ${best.name}, ${best.score}` : 'none of this kind']
          : [h('span', { class: 'name' }, best.name), verdictPill(f.result.verdict, best.score)])),
      h('div', { class: 'fp-meta' }, `${f.count}× from `, hosts, more, ' · ',
        h('button', { class: 'linkish', onclick: () => { if (open) ui.open.delete(f.key); else ui.open.add(f.key); fingerprintsPage(); } }, open ? 'Hide signature' : 'As a signature')),
      open ? h('div', {}, h('pre', {}, f.suggest), h('div', { class: 'toolbar', style: 'margin:8px 0 0' }, copy, h('span', { class: 'muted' }, 'Name it, set its family, and pass the file with -sigs.'))) : null);
  }));
  page.replaceChildren(head('Fingerprints', 'Each distinct opening packet, least known first.', toggle),
    shown.length ? list : h('p', { class: 'empty' }, ui.unmatched ? 'Every fingerprint has a confident match.' : 'No SYN or SYN+ACK yet.'));
}

// --- signatures --------------------------------------------------------------
async function signaturesPage() {
  setNav('signatures');
  if (!state.sigs) state.sigs = await api('/api/signatures');
  const db = state.sigs;
  const v = current() ? await view() : null;
  const hits = new Map();
  if (v) for (const r of v.rows) hits.set(r.name, (hits.get(r.name) || 0) + 1);

  const area = h('textarea', { spellcheck: 'false', 'aria-label': 'Fingerprint line', placeholder: 'syn v4 ttl=64 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+' });
  area.value = state.tryText;
  const out = h('div', {});
  const showResult = (res) => {
    if (!res) { out.replaceChildren(); return; }
    if (res.error) { out.replaceChildren(h('p', { class: 'status err' }, res.error)); return; }
    const cands = res.result.candidates || [];
    out.replaceChildren(
      h('p', { style: 'margin:14px 0 0' }, verdictPill(res.result.verdict, cands[0] ? cands[0].score : 0), ' ', res.result.verdict === 'unknown' ? 'No signature comes close.' : cands[0].name,
        res.link && res.link.mtu ? h('span', { class: 'muted' }, ` · MTU ${res.link.mtu}, ${res.link.name}`) : null),
      h('ul', { class: 'cands' }, cands.map((c) => h('li', {}, h('div', { class: 'top' }, h('span', {}, c.name), h('span', { class: 'count' }, `${c.score}`)), weights(c.checks),
        h('div', { class: 'muted', style: 'font-size:12px' }, c.checks.filter((x) => x.weight && !x.ok).map((x) => `${x.field}: saw ${x.got}, wants ${x.want}`).join(' · ') || 'every named field fits')))),
      res.result.verdict !== 'match' ? h('pre', {}, res.suggest) : null);
  };
  const run = async () => {
    state.tryText = area.value;
    try {
      state.tryResult = await api('/api/explain', { method: 'POST', body: area.value });
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      state.tryResult = { error: e.message };
    }
    showResult(state.tryResult);
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult(state.tryResult);

  const groups = db.families.filter((f) => db.os.some((o) => o.family === f.id)).map((f) => h('div', { class: 'os-group' },
    h('h3', {}, h('span', { class: 'dot', style: `background:${famColor(f.id)}` }), f.label),
    db.os.filter((o) => o.family === f.id).map((o) => h('div', { class: 'os' },
      h('div', { class: 'top' }, h('span', { class: 'name' }, o.name), h('span', { class: 'muted', style: 'font-size:12px' }, hits.get(o.name) ? `${hits.get(o.name)} host${hits.get(o.name) === 1 ? '' : 's'} here · ` : '', `${o.source}:${o.line}`)),
      o.note ? h('p', {}, o.note) : null,
      h('ul', {}, o.sigs.map((s) => h('li', {}, s.text)))))));

  page.replaceChildren(head('Signatures', `${db.records} systems, ${db.count} signatures from ${db.sources.join(', ')}.`),
    h('div', { class: 'sig-grid' },
      h('div', {}, groups),
      h('div', {},
        h('section', { class: 'try' }, h('h2', {}, 'Try a fingerprint', h('small', {}, 'Ctrl+Enter')), area,
          h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Explain'), h('span', { class: 'muted', style: 'font-size:12.5px' }, 'Paste a line from the Fingerprints page and edit any field.')), out),
        h('section', {}, h('h2', {}, 'Quirks'), h('table', { class: 'glossary' }, h('tbody', {}, db.quirks.map((q) => h('tr', {}, h('td', {}, q.Name), h('td', {}, q.Meaning)))))),
        h('section', {}, h('h2', {}, 'Option letters'), h('p', { class: 'muted' }, 'M maximum segment size · N no-op · W window scale · S SACK permitted · K SACK block · T timestamps · E end of list · ?n any other kind')))));
}

// --- captures ----------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const status = h('p', { class: 'status' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng file here'),
    h('span', {}, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. It is read in memory; nothing is sent anywhere else.'));
  const upload = async (file) => {
    if (!file) return;
    status.className = 'status';
    status.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      state.cid = info.id;
      state.known = null;
      sessionStorage.setItem('sonarfox.capture', state.cid);
      status.textContent = `${info.name}: ${num(info.stats.hosts)} hosts from ${num(info.stats.frames)} frames.`;
      await refreshCaptures();
      location.hash = '#/radar';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      status.className = 'status err';
      status.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => h('tr', {},
    h('td', {}, h('a', { href: '#/radar', onclick: () => { state.cid = c.id; state.known = null; sessionStorage.setItem('sonarfox.capture', c.id); renderSide(); } }, c.name),
      h('div', { class: 'muted', style: 'font-size:12px' }, c.source)),
    h('td', {}, c.format ? `${c.format} · ${c.link}` : '–'),
    h('td', { class: 'num' }, num(c.stats.frames)),
    h('td', { class: 'num' }, num(c.stats.hosts)),
    h('td', {}, c.live ? h('span', { class: 'pill match' }, 'live') : c.error ? h('span', { class: 'pill bad', title: c.error }, 'stopped early') : h('span', { class: 'pill' }, 'read')),
    h('td', {}, h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f))))));
  page.replaceChildren(head('Captures', 'Files this panel has read. Reports cover every host in a capture.'),
    rows.length ? h('div', { class: 'table-wrap cap-list' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Format'), h('th', { class: 'num' }, 'Frames'), h('th', { class: 'num' }, 'Hosts'), h('th', {}, 'State'), h('th', { class: 'num' }, 'Report'))),
      h('tbody', {}, rows))) : h('p', { class: 'empty' }, 'No captures yet.'),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, status] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- about ---------------------------------------------------------------------
function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  page.replaceChildren(head('About', `sonarfox ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'sonarfox reads packet captures and tells which operating systems are on the network. It never sends a packet: everything comes from the SYN that opens a TCP connection and the SYN+ACK that answers it, the two packets that still carry a stack’s defaults.'),
      h('h2', {}, 'What it looks at'),
      h('ul', {},
        h('li', {}, 'The initial TTL, which also gives the distance in hops.'),
        h('li', {}, 'The window, and whether it is a multiple of the MSS.'),
        h('li', {}, 'The window scale and the exact order of TCP options.'),
        h('li', {}, 'Quirks: the don’t-fragment bit, IP IDs, ECN, odd flags and timestamps.'),
        h('li', {}, 'The MSS, which betrays tunnels and PPPoE links, and how fast TCP timestamps tick.')),
      h('h2', {}, 'How sure it is'),
      h('p', {}, 'Every field a signature names carries a weight. A host is a match at 85 of 100 or more and a close match from 60. Tuned stacks, proxies and NAT gateways shift fingerprints, so the host page shows each field against the closest signatures.'),
      h('h2', {}, 'Teaching it'),
      h('p', {}, 'On the Fingerprints page any line turns into a signature. Name it, put it in a file and start sonarfox with ', h('code', {}, '-sigs file'), '.'),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'Captures stay in this process. The panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt ----------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('sonarfox.token', state.token); boot(); } },
    input, h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Open')));
  page.replaceChildren(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- routing and live updates ------------------------------------------------------
let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  tip.hidden = true;
  const hash = (location.hash || '#/radar').split('?')[0];
  const [, name, ...rest] = hash.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'hosts': await hostsPage(); break;
      case 'host': await hostPage(arg); break;
      case 'fingerprints': await fingerprintsPage(); break;
      case 'signatures': await signaturesPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': aboutPage(); break;
      default: await radarPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else page.replaceChildren(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderSide();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderSide();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'signatures' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.textContent = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.textContent = 'reconnecting…'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('sonarfox.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('sonarfox.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    page.replaceChildren(head('Cannot reach sonarfox', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderSide();
  stream();
  route();
}

boot();
