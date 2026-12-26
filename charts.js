/* Hand-built SVG charts — no chart library, no build step, crisp at any size. */

export function donutSVG(segments, { size = 148, thickness = 15 } = {}){
  const total = segments.reduce((s, x) => s + x.value, 0);
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  const cx = size / 2, cy = size / 2;

  if (!total) {
    return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img">
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#16212e" stroke-width="${thickness}"/>
    </svg>`;
  }

  let offset = 0;
  const arcs = segments.filter(s => s.value > 0).map(s => {
    const len = (s.value / total) * c;
    const arc = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none"
      stroke="${s.color}" stroke-width="${thickness}" stroke-linecap="butt"
      stroke-dasharray="${len - 1.5} ${c - len + 1.5}"
      stroke-dashoffset="${-offset}"
      transform="rotate(-90 ${cx} ${cy})"><title>${s.label}: ${s.value}</title></circle>`;
    offset += len;
    return arc;
  }).join('');

  return `<svg class="chart donut" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="distribution">
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#131c27" stroke-width="${thickness}"/>
    ${arcs}
  </svg>`;
}

export function areaSVG(values, { width = 620, height = 150, color = '#2dd4bf' } = {}){
  const max = Math.max(1, ...values);
  const pad = 6;
  const w = width - pad * 2;
  const h = height - pad * 2;
  const step = values.length > 1 ? w / (values.length - 1) : w;

  const pts = values.map((v, i) => {
    const x = pad + i * step;
    const y = pad + h - (v / max) * h;
    return [x, y];
  });

  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const area = `${line} L${(pad + w).toFixed(1)},${(pad + h).toFixed(1)} L${pad},${(pad + h).toFixed(1)} Z`;

  const grid = [0.25, 0.5, 0.75].map(f => {
    const y = pad + h * f;
    return `<line x1="${pad}" x2="${pad + w}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}" stroke="#16202c" stroke-width="1" stroke-dasharray="3 4"/>`;
  }).join('');

  const dots = pts.filter((_, i) => values[i] > 0).map(([x, y]) =>
    `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.4" fill="${color}"/>`).join('');

  return `<svg class="chart area" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="volume over time">
    <defs>
      <linearGradient id="areaFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity=".34"/>
        <stop offset="100%" stop-color="${color}" stop-opacity="0"/>
      </linearGradient>
    </defs>
    ${grid}
    <path d="${area}" fill="url(#areaFill)"/>
    <path d="${line}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
    ${dots}
  </svg>`;
}

export function barsHTML(items, { color = '#2dd4bf', empty = '—' } = {}){
  if (!items.length) return `<p class="muted">${empty}</p>`;
  const max = Math.max(...items.map(i => i.value), 1);
  return items.map(i => `
    <div class="bar-row">
      <span class="bar-label" title="${escapeAttr(i.label)}">${escapeAttr(i.label)}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${(i.value / max * 100).toFixed(1)}%;background:${i.color || color}"></span></span>
      <span class="bar-val">${i.value}</span>
    </div>`).join('');
}

export function legendHTML(segments, total){
  return segments.map(s => `
    <div class="legend-row">
      <span class="legend-swatch" style="background:${s.color}"></span>
      <span>${escapeAttr(s.label)}</span>
      <span class="count">${s.value}</span>
      <span class="pct">${total ? Math.round((s.value / total) * 100) : 0}%</span>
    </div>`).join('');
}

function escapeAttr(s){
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
