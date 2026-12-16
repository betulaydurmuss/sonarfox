// The radar: one slice per family, distance from the capture point in hops
// as the radius, one blip per host. A sweep turns over it and blips glow as
// it passes; hosts that just appeared send out a ping.

const NS = 'http://www.w3.org/2000/svg';
const R = 250;
const CENTER = 320;
const RINGS = [0, 5, 10, 20, 30];
const PERIOD = 6000;
const SHORT = { windows: 'Windows', linux: 'Linux', apple: 'Apple', bsd: 'BSD', network: 'Network', embedded: 'Embedded', scanner: 'Scanners', other: 'Other', unknown: 'Unknown' };

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export function famColor(id) {
  return `var(--${id || 'unknown'})`;
}

function el(tag, attrs, parent) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  if (parent) parent.append(n);
  return n;
}

// radius maps hops to a distance from the centre; the square root keeps
// the nearby hosts, which are most of them, apart.
function radius(hops) {
  const h = Math.min(Math.max(hops, 0), 32);
  return R * (0.2 + 0.8 * Math.sqrt(h / 32));
}

// hash turns an address into two stable numbers in [0, 1).
function hash(s) {
  let a = 2166136261;
  let b = 5381;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    a = Math.imul(a ^ c, 16777619);
    b = Math.imul(b, 33) ^ c;
  }
  return [((a >>> 0) % 10007) / 10007, ((b >>> 0) % 9973) / 9973];
}

const polar = (deg, r) => {
  const t = (deg * Math.PI) / 180;
  return [CENTER + r * Math.cos(t), CENTER + r * Math.sin(t)];
};

/**
 * Draws the radar.
 * @param {Array} families  [{id, label, count}] in display order
 * @param {Array} rows      host rows from the API
 * @param {object} opts     { fresh: Set of new addresses, onPick(addr), onHover(row, event|null) }
 */
export function radar(families, rows, opts) {
  // Only families with hosts get a slice, unless that leaves too few.
  const shown = families.filter((f) => f.count > 0);
  families = shown.length >= 3 ? shown : families;
  const svg = el('svg', { viewBox: '-40 0 720 640', class: 'radar', role: 'img', 'aria-label': `Radar of ${rows.length} hosts by family and distance` });
  const n = families.length;
  const span = 360 / n;
  const start = -90;

  for (const h of RINGS) {
    el('circle', { cx: CENTER, cy: CENTER, r: radius(h), class: 'ring' }, svg);
  }
  el('circle', { cx: CENTER, cy: CENTER, r: R + 6, class: 'ring outer' }, svg);
  families.forEach((f, i) => {
    const a = start + i * span;
    const [x, y] = polar(a, R + 6);
    el('line', { x1: CENTER, y1: CENTER, x2: x, y2: y, class: 'spoke' }, svg);
    const mid = a + span / 2;
    const [lx, ly] = polar(mid, R + 30);
    const t = el('text', {
      x: lx, y: ly, class: 'sector-label' + (f.count ? '' : ' none'),
      'text-anchor': Math.abs(Math.cos((mid * Math.PI) / 180)) < 0.25 ? 'middle' : Math.cos((mid * Math.PI) / 180) > 0 ? 'start' : 'end',
      'dominant-baseline': 'middle',
    }, svg);
    t.textContent = `${SHORT[f.id] || f.label} ${f.count}`;
  });
  for (const h of RINGS.slice(1)) {
    const t = el('text', { x: CENTER + 4, y: CENTER - radius(h) - 3, class: 'ring-label' }, svg);
    t.textContent = h === RINGS[RINGS.length - 1] ? `${h}+ hops` : String(h);
  }

  // The sweep: a fading wedge behind a leading edge.
  const sweep = el('g', { class: 'sweep-g' }, svg);
  const wedges = 14;
  for (let i = 0; i < wedges; i++) {
    const a0 = -((i + 1) * 3);
    const a1 = -(i * 3);
    const [x0, y0] = polar(a0, R + 6);
    const [x1, y1] = polar(a1, R + 6);
    el('path', {
      d: `M${CENTER},${CENTER} L${x0},${y0} A${R + 6},${R + 6} 0 0 1 ${x1},${y1} Z`,
      fill: 'var(--accent)', 'fill-opacity': (0.16 * (1 - i / wedges)).toFixed(3),
    }, sweep);
  }
  const [ex, ey] = polar(0, R + 6);
  el('line', { x1: CENTER, y1: CENTER, x2: ex, y2: ey, stroke: 'var(--accent)', 'stroke-width': 1.5, 'stroke-opacity': 0.7 }, sweep);

  const index = new Map(families.map((f, i) => [f.id, i]));
  const blips = [];
  const layer = el('g', {}, svg);
  for (const r of rows) {
    if (!index.has(r.family)) continue;
    const i = index.get(r.family);
    const [u, v] = hash(r.addr);
    const angle = start + i * span + span * (0.14 + 0.72 * u);
    // Hosts at the same distance spread across a band, wider in the
    // middle where most of them sit.
    const band = r.hops === 0 ? R * 0.17 : 14;
    const dist = Math.min(Math.max(radius(r.hops) + (v - 0.5) * band, 14), R);
    const [x, y] = polar(angle, dist);
    const color = famColor(r.family);
    if (r.worst === 'bad') el('circle', { cx: x, cy: y, r: 9.5, class: 'alarm' }, layer);
    const b = el('circle', {
      cx: x, cy: y, r: 5.5, fill: color, stroke: color,
      class: `blip ${r.verdict}`, tabindex: 0, role: 'link', 'aria-label': `${r.addr}, ${r.name}, ${r.hops} hops`,
    }, layer);
    b.addEventListener('click', () => opts.onPick(r.addr));
    b.addEventListener('keydown', (e) => { if (e.key === 'Enter') opts.onPick(r.addr); });
    b.addEventListener('mouseenter', (e) => opts.onHover(r, e));
    b.addEventListener('mousemove', (e) => opts.onHover(r, e));
    b.addEventListener('mouseleave', () => opts.onHover(null, null));
    blips.push({ el: b, angle: ((angle % 360) + 360) % 360 });
    if (opts.fresh && opts.fresh.has(r.addr) && !reducedMotion()) {
      const p = el('circle', { cx: x, cy: y, r: 5, class: 'ping-ring', fill: 'none', stroke: color, 'stroke-width': 2 }, layer);
      el('animate', { attributeName: 'r', from: 5, to: 28, dur: '1.8s', fill: 'freeze' }, p);
      el('animate', { attributeName: 'stroke-opacity', from: 0.9, to: 0, dur: '1.8s', fill: 'freeze' }, p);
    }
  }

  if (reducedMotion()) {
    sweep.setAttribute('transform', `rotate(-60 ${CENTER} ${CENTER})`);
    return svg;
  }
  // One clock for every radar, so a redraw does not restart the sweep.
  const frame = () => {
    if (!svg.isConnected) {
      if (svg.dataset.started) return;
      requestAnimationFrame(frame);
      return;
    }
    svg.dataset.started = '1';
    const deg = ((performance.now() % PERIOD) / PERIOD) * 360;
    sweep.setAttribute('transform', `rotate(${deg.toFixed(2)} ${CENTER} ${CENTER})`);
    for (const b of blips) {
      const behind = (deg - b.angle + 360) % 360;
      b.el.style.opacity = (0.5 + 0.5 * Math.max(0, 1 - behind / 270)).toFixed(2);
    }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
  return svg;
}
