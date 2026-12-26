/* View rendering. Pure functions: state in, HTML string out. */

import { t, getLang, fmtDateTime, fmtTime, fmtAgo, fmtNum, tacticName } from './i18n.js';
import { triage, BASE_SCORE, WEIGHTS, VERDICT_BANDS, SEV_BANDS } from './triage.js';
import { computeStats } from './store.js';
import { donutSVG, areaSVG, barsHTML, legendHTML } from './charts.js';
import { buildReport, buildTicket, groupFor, priorityFor } from './report.js';
import { ASSETS, USERS, INTEL, SOURCES } from './data.js';

export const SEV_COLOR = { critical: '#f87171', high: '#fb923c', medium: '#fbbf24', low: '#38bdf8', info: '#94a3b8' };
const VERDICT_COLOR = { tp: '#ef4444', suspicious: '#fbbf24', fp: '#34d399' };

export function esc(s){
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const L = (en, ar) => (getLang() === 'ar' ? ar : en);

export function sevBadge(sev){ return `<span class="badge sev-${sev}">${t('sev.' + sev)}</span>`; }
export function verdictBadge(v){ return `<span class="badge verdict-${v}">${t('verdict.' + v)}</span>`; }
export function statusBadge(s){ return `<span class="badge no-dot status-${s}">${t('status.' + s)}</span>`; }

function titleOf(alert){
  return getLang() === 'ar' && alert.titleAr ? alert.titleAr : alert.title;
}
function descOf(alert){
  return getLang() === 'ar' && alert.descAr ? alert.descAr : alert.desc;
}
const KIND_LABELS = {
  'ransomware': ['Ransomware', 'برامج الفدية'],
  'credential-dumping': ['Credential dumping', 'سرقة بيانات الاعتماد'],
  'c2': ['Command and control (C2)', 'تحكم وقيادة (C2)'],
  'bec': ['Business email compromise (BEC)', 'انتحال بريدي (BEC)'],
  'exfil': ['Data exfiltration', 'تسريب بيانات'],
  'dns-tunnel': ['DNS tunnelling', 'أنفاق DNS'],
  'rdp-bruteforce': ['RDP brute force', 'تخمين RDP'],
  'powershell': ['Script execution (PowerShell)', 'تنفيذ سكربت (PowerShell)'],
  'cloud-root': ['Cloud root account', 'حساب جذر سحابي'],
  'sqli': ['SQL injection', 'حقن SQL'],
  'unsigned-binary': ['Unsigned binary', 'ملف غير موقّع'],
  'phishing': ['Phishing', 'تصيّد'],
  'bruteforce': ['Password brute force', 'تخمين كلمات المرور'],
  'service-account': ['Service account misuse', 'إساءة استخدام حساب خدمة'],
  'port-scan': ['Port scanning', 'مسح منافذ'],
};

function kindLabel(kind){
  const pair = KIND_LABELS[kind];
  if (pair) return L(pair[0], pair[1]);
  const s = String(kind || '').replace(/-/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function alertRow(a, tr, d){
  const status = d?.status || 'new';
  const verdict = d?.verdict || tr.verdict;
  return `<tr data-id="${esc(a.id)}" tabindex="0" aria-selected="false">
    <td class="cell-main">
      <div class="cell-title">
        <strong>${esc(titleOf(a))}</strong>
        <span>${esc(a.id)} · ${esc(a.source)}${a.technique ? ' · ' + esc(a.technique.id) : ''}</span>
      </div>
    </td>
    <td data-th="${t('table.severity')}">${sevBadge(tr.severity)}</td>
    <td data-th="${t('table.verdict')}">${verdictBadge(verdict)}</td>
    <td data-th="${t('table.status')}">${statusBadge(status)}</td>
    <td data-th="${t('table.host')}"><span class="mono">${esc(a.host || '—')}</span></td>
    <td data-th="${t('table.time')}"><span class="td-num" title="${esc(fmtDateTime(a.ts))}">${esc(fmtTime(a.ts))}</span></td>
    <td data-th="${t('table.risk')}">
      <div class="risk-bar">
        <span class="risk-track"><span class="risk-fill" style="width:${tr.score}%;--sev-color:${SEV_COLOR[tr.severity]}"></span></span>
        <span class="td-num">${tr.score}</span>
      </div>
    </td>
  </tr>`;
}

function emptyCard({ title, line, primary = true }){
  return `<section class="card empty-card">
    <span class="empty-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M4 5h16v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5z"/><path d="M4 13h4l1.5 2h5L16 13h4"/>
      </svg>
    </span>
    <h2>${esc(title)}</h2>
    <p>${esc(line)}</p>
    <div class="empty-actions">
      ${primary ? `<button class="btn btn-primary" type="button" data-action="add-alert">${t('action.addAlert')}</button>` : ''}
      <button class="btn" type="button" data-action="import">${t('action.importFile')}</button>
    </div>
  </section>`;
}

/* ---------------- dashboard ---------------- */

export function dashboard(state){
  const s = computeStats(state);

  if (!state.alerts.length){
    return `<div class="page-head"><div>
      <h1>${t('dash.title')}</h1>
      <p class="sub">${t('dash.sub')}</p>
    </div></div>
    ${emptyCard({ title: t('empty.dashTitle'), line: t('empty.dashLine') })}`;
  }

  const sevSegments = ['critical', 'high', 'medium', 'low', 'info']
    .map(k => ({ label: t('sev.' + k), value: s.bySeverity[k], color: SEV_COLOR[k] }));
  const verdictItems = ['tp', 'suspicious', 'fp']
    .map(k => ({ label: t('verdict.' + k), value: s.byVerdict[k], color: VERDICT_COLOR[k] }));
  const sourceItems = Object.entries(s.bySource)
    .sort((a, b) => b[1] - a[1]).slice(0, 6)
    .map(([label, value]) => ({ label, value }));
  const tacticItems = Object.entries(s.byTactic)
    .sort((a, b) => b[1] - a[1]).slice(0, 5)
    .map(([id, value]) => ({ label: tacticName(id), value, color: '#60a5fa' }));

  const topOpen = s.rows
    .filter(r => r.status !== 'closed')
    .sort((a, b) => b.tr.score - a.tr.score)
    .slice(0, 6);

  const precision = s.precision === null ? '—' : s.precision + '%';
  const hourLabels = [];
  const now = new Date();
  for (let i = 23; i >= 0; i -= 6){
    const d = new Date(now.getTime() - i * 3600000);
    hourLabels.push(fmtTime(d.toISOString()));
  }

  return `
  <div class="page-head">
    <div>
      <h1>${t('dash.title')}</h1>
      <p class="sub">${t('dash.sub')}</p>
    </div>
  </div>

  <div class="grid kpis">
    <div class="card kpi" style="--kpi-color:#60a5fa">
      <span class="kpi-label">${t('kpi.total')}</span>
      <span class="kpi-value">${fmtNum(s.total)}</span>
      <span class="kpi-foot">${t('kpi.foot.total')}</span>
    </div>
    <div class="card kpi" style="--kpi-color:#2dd4bf">
      <span class="kpi-label">${t('kpi.open')}</span>
      <span class="kpi-value">${fmtNum(s.open)}</span>
      <span class="kpi-foot">${t('kpi.foot.open')}</span>
    </div>
    <div class="card kpi" style="--kpi-color:#f87171">
      <span class="kpi-label">${t('kpi.critical')}</span>
      <span class="kpi-value">${fmtNum(s.criticalOpen)}</span>
      <span class="kpi-foot">${t('kpi.foot.critical')}</span>
    </div>
    <div class="card kpi" style="--kpi-color:#a78bfa">
      <span class="kpi-label">${t('kpi.tpRate')}</span>
      <span class="kpi-value">${precision}</span>
      <span class="kpi-foot">${t('kpi.foot.tpRate')}</span>
    </div>
    <div class="card kpi" style="--kpi-color:#34d399">
      <span class="kpi-label">${t('kpi.fp')}</span>
      <span class="kpi-value">${fmtNum(s.fpClosed)}</span>
      <span class="kpi-foot">${t('kpi.foot.fp')}</span>
    </div>
  </div>

  <div class="grid two-col" style="margin-block-start:14px">
    <section class="card">
      <div class="card-head"><h2>${t('chart.volume')}</h2><span class="hint">${t('chart.volumeHint')}</span></div>
      <div class="card-body">
        ${areaSVG(s.buckets, { width: 640, height: 168 })}
        <div class="spark-labels">${hourLabels.map(h => `<span>${esc(h)}</span>`).join('')}</div>
      </div>
    </section>
    <section class="card">
      <div class="card-head"><h2>${t('chart.severity')}</h2><span class="hint">${t('chart.severityHint')}</span></div>
      <div class="card-body">
        <div class="donut-wrap">
          ${donutSVG(sevSegments)}
          <div class="legend">${legendHTML(sevSegments, s.total)}</div>
        </div>
      </div>
    </section>
  </div>

  <div class="grid three-col" style="margin-block-start:14px">
    <section class="card">
      <div class="card-head"><h2>${t('chart.verdicts')}</h2><span class="hint">${t('chart.verdictsHint')}</span></div>
      <div class="card-body">${barsHTML(verdictItems)}</div>
    </section>
    <section class="card">
      <div class="card-head"><h2>${t('chart.sources')}</h2><span class="hint">${t('chart.sourcesHint')}</span></div>
      <div class="card-body">${barsHTML(sourceItems, { color: '#2dd4bf' })}</div>
    </section>
    <section class="card">
      <div class="card-head"><h2>${t('chart.tactics')}</h2><span class="hint">${t('chart.tacticsHint')}</span></div>
      <div class="card-body">${barsHTML(tacticItems, { color: '#60a5fa' })}</div>
    </section>
  </div>

  <section class="card" style="margin-block-start:14px">
    <div class="card-head">
      <h2>${t('nav.inbox')}</h2>
      <a class="hint" href="#/inbox" style="text-decoration:none">${t('filter.all')} →</a>
    </div>
    <div class="card-body" style="padding-top:10px">
      ${topOpen.length ? `<div class="table-wrap"><table><thead><tr>
        <th>${t('table.alert')}</th><th>${t('table.severity')}</th><th>${t('table.verdict')}</th>
        <th>${t('table.status')}</th><th>${t('table.host')}</th><th>${t('table.time')}</th><th>${t('table.risk')}</th>
      </tr></thead><tbody>${topOpen.map(r => alertRow(r.alert, r.tr, r.decision)).join('')}</tbody></table></div>`
      : `<p class="muted">${t('inbox.empty')}</p>`}
    </div>
  </section>`;
}

/* ---------------- inbox ---------------- */

export function inbox(state, filters){
  if (!state.alerts.length){
    return `<div class="page-head"><div>
      <h1>${t('inbox.title')}</h1>
      <p class="sub">${t('inbox.sub')}</p>
    </div></div>
    ${emptyCard({ title: t('empty.inboxTitle'), line: t('empty.inboxLine') })}`;
  }

  const s = computeStats(state);
  const q = (filters.q || '').trim().toLowerCase();

  const rows = s.rows.filter(r => {
    if (filters.status !== 'all' && r.status !== filters.status) return false;
    if (filters.severity !== 'all' && r.severity !== filters.severity) return false;
    if (filters.source !== 'all' && r.alert.source !== filters.source) return false;
    if (q){
      const hay = [r.alert.id, r.alert.title, r.alert.titleAr, r.alert.host, r.alert.user, r.alert.srcIp, r.alert.dstIp, r.alert.domain, r.alert.source, r.alert.technique?.id]
        .join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  rows.sort((a, b) => {
    const closedA = a.status === 'closed' ? 1 : 0;
    const closedB = b.status === 'closed' ? 1 : 0;
    if (closedA !== closedB) return closedA - closedB;
    return b.tr.score - a.tr.score;
  });

  const sources = [...new Set(state.alerts.map(a => a.source))].sort();
  const seg = (value, label) => `<button type="button" data-filter="status" data-value="${value}" aria-pressed="${filters.status === value}">${label}</button>`;

  return `
  <div class="page-head">
    <div>
      <h1>${t('inbox.title')}</h1>
      <p class="sub">${t('inbox.sub')}</p>
    </div>
  </div>

  <div class="toolbar">
    <div class="segmented" role="group" aria-label="${t('filter.status')}">
      ${seg('all', t('filter.all'))}
      ${seg('new', t('status.new'))}
      ${seg('review', t('status.review'))}
      ${seg('escalated', t('status.escalated'))}
      ${seg('closed', t('status.closed'))}
    </div>
    <select class="input" data-filter="severity" aria-label="${t('filter.severity')}">
      <option value="all">${t('filter.allSeverities')}</option>
      ${['critical', 'high', 'medium', 'low', 'info'].map(k => `<option value="${k}" ${filters.severity === k ? 'selected' : ''}>${t('sev.' + k)}</option>`).join('')}
    </select>
    <select class="input" data-filter="source" aria-label="${t('filter.source')}">
      <option value="all">${t('filter.allSources')}</option>
      ${sources.map(src => `<option value="${esc(src)}" ${filters.source === src ? 'selected' : ''}>${esc(src)}</option>`).join('')}
    </select>
    <span class="spacer"></span>
    <span class="muted" style="font-size:12px">${t('inbox.count', { n: fmtNum(rows.length) })}</span>
  </div>

  ${rows.length ? `<div class="table-wrap"><table>
    <thead><tr>
      <th>${t('table.alert')}</th><th>${t('table.severity')}</th><th>${t('table.verdict')}</th>
      <th>${t('table.status')}</th><th>${t('table.host')}</th><th>${t('table.time')}</th><th>${t('table.risk')}</th>
    </tr></thead>
    <tbody>${rows.map(r => alertRow(r.alert, r.tr, r.decision)).join('')}</tbody>
  </table></div>`
  : `<div class="card empty"><strong>${t('inbox.empty')}</strong><span>${t('inbox.emptyHint')}</span></div>`}`;
}

/* ---------------- detail ---------------- */

function reasonItem(e){
  const cls = e.kind === 'for' ? 'reason-for' : e.kind === 'against' ? 'reason-against' : 'reason-neutral';
  const wcls = e.weight > 0 ? 'pos' : e.weight < 0 ? 'neg' : 'zero';
  const label = e.weight > 0 ? `+${e.weight}` : e.weight < 0 ? `${e.weight}` : 'base';
  return `<li class="${cls}">
    <span class="reason-dot"></span>
    <span class="reason-text">${esc(t(e.key, e.params))}</span>
    <span class="weight ${wcls}">${label}</span>
  </li>`;
}

export function detail(state, id){
  const alert = state.alerts.find(a => a.id === id);
  if (!alert) return `<div class="card empty"><strong>${t('detail.missing')}</strong><a href="#/inbox">${t('action.back')}</a></div>`;

  const tr = triage(alert, state.alerts);
  const d = state.decisions[alert.id] || null;
  const status = d?.status || 'new';
  const verdict = d?.verdict || tr.verdict;
  const asset = tr.asset;
  const user = tr.user;
  const related = state.alerts.filter(a => tr.related.includes(a.id));

  const intelRow = (ioc) => {
    if (!ioc.intel) return `<span class="muted">${t('enrich.none')}</span>`;
    const rep = ioc.intel.allowlist ? 'allowlisted' : ioc.intel.rep;
    const cls = rep === 'malicious' ? 'sev-critical' : rep === 'suspicious' ? 'sev-medium' : 'verdict-fp';
    return `<span class="badge no-dot ${cls}">${t('enrich.' + (rep === 'allowlisted' ? 'allowlisted' : rep))}</span> <span class="muted">${esc(ioc.intel.label)}</span>`;
  };

  return `
  <button class="back" data-nav="inbox">← ${t('action.back')}</button>

  <div class="detail" style="margin-block-start:8px">
    <div class="detail-main">
      <section class="card card-pad">
        <div class="alert-title">
          ${sevBadge(tr.severity)}
          ${verdictBadge(verdict)}
          ${statusBadge(status)}
          <span class="chip">${esc(kindLabel(alert.kind))}</span>
        </div>
        <h1 style="margin-block-start:10px">${esc(titleOf(alert))}</h1>
        <p class="muted" style="margin-block-start:8px;font-size:13px">${esc(descOf(alert))}</p>
        <dl class="facts">
          <div class="fact"><dt>${t('common.source')}</dt><dd>${esc(alert.source)}</dd></div>
          <div class="fact"><dt>${t('common.time')}</dt><dd>${esc(fmtDateTime(alert.ts))} <span class="muted">(${esc(fmtAgo(alert.ts))})</span></dd></div>
          <div class="fact"><dt>${t('common.host')}</dt><dd class="mono">${esc(alert.host || '—')}${asset ? ` <span class="muted">· ${esc(getLang() === 'ar' ? asset.roleAr : asset.role)}</span>` : ''}</dd></div>
          <div class="fact"><dt>${t('common.user')}</dt><dd class="mono">${esc(alert.user || '—')}${user?.privileged ? ` <span class="badge no-dot sev-high" style="margin-inline-start:4px">${t('enrich.privileged')}</span>` : ''}</dd></div>
          <div class="fact"><dt>${t('common.count')}</dt><dd>${fmtNum(alert.count)}</dd></div>
          <div class="fact"><dt>${t('common.mitre')}</dt><dd>${alert.technique ? `${esc(alert.technique.id)} · ${esc(tacticName(alert.technique.tactic))}` : '—'}</dd></div>
          ${alert.process ? `<div class="fact" style="grid-column:1/-1"><dt>${t('form.process')}</dt><dd class="mono">${esc(alert.process)}</dd></div>` : ''}
        </dl>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.reasoning')}</h2><span class="hint">${t('detail.reasoningHint')}</span></div>
        <div class="card-body"><ul class="reasoning">${tr.evidence.map(reasonItem).join('')}</ul></div>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.actions')}</h2><span class="hint">${t('detail.actionsHint')}</span></div>
        <div class="card-body"><ol class="actions-list">${tr.actions.map(a => `<li><span>${esc(t(a.key, a.params))}</span></li>`).join('')}</ol></div>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.raw')}</h2><span class="hint">JSON</span></div>
        <div class="card-body">
          <pre class="report">${esc(JSON.stringify({
            id: alert.id, ts: alert.ts, source: alert.source, kind: alert.kind,
            host: alert.host, user: alert.user, src_ip: alert.srcIp, dst_ip: alert.dstIp,
            domain: alert.domain, hash: alert.hash, url: alert.url, process: alert.process,
            count: alert.count, technique: alert.technique,
          }, null, 2))}</pre>
        </div>
      </section>
    </div>

    <aside class="detail-side">
      <section class="card card-pad">
        <div class="verdict-hero">
          <div class="verdict-score" style="--p:${tr.score};--sev-color:${SEV_COLOR[tr.severity]}"><span>${tr.score}</span></div>
          <div class="verdict-meta">
            <span class="label">${t('detail.score')}</span>
            <span class="value" style="color:${SEV_COLOR[tr.severity]}">${t('sev.' + tr.severity)}</span>
            <span class="muted" style="font-size:12px">${t('detail.confidence')} ${tr.confidence}%</span>
          </div>
        </div>
        <div class="chip-row" style="margin-block-start:14px">
          <span class="chip">${t('detail.engine')}: <code>${t('verdict.' + tr.verdict)}</code></span>
          <span class="chip">${t('detail.analyst')}: <code>${d ? t('verdict.' + d.verdict) : t('detail.noDecision')}</code></span>
        </div>
        <button class="btn btn-primary" style="width:100%;margin-block-start:14px" data-report="${esc(alert.id)}">${t('action.openReport')}</button>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.decision')}</h2><span class="hint">${t('detail.decisionHint')}</span></div>
        <div class="card-body">
          <textarea class="note-area" id="analystNote" placeholder="${t('detail.notePlaceholder')}">${esc(d?.note || '')}</textarea>
          <div class="decision-bar" style="margin-block-start:10px">
            <button class="btn btn-sm" data-decide="accept" data-id="${esc(alert.id)}">${t('detail.accept')}</button>
            <button class="btn btn-sm btn-danger" data-decide="escalate" data-id="${esc(alert.id)}">${t('detail.escalate')}</button>
            <button class="btn btn-sm" data-decide="fp" data-id="${esc(alert.id)}">${t('detail.markFp')}</button>
            ${status === 'closed' ? `<button class="btn btn-sm btn-ghost" data-decide="reopen" data-id="${esc(alert.id)}">${t('detail.reopen')}</button>` : ''}
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.iocs')}</h2><span class="hint">${t('detail.iocsHint')}</span></div>
        <div class="card-body">
          ${tr.iocs.length ? `<table class="ioc-table">${tr.iocs.map(ioc => `
            <tr>
              <td class="ioc-type">${esc(ioc.type)}</td>
              <td>
                <div class="ioc-val">${esc(ioc.value)}</div>
                <div style="margin-block-start:4px">${intelRow(ioc)}</div>
              </td>
            </tr>`).join('')}</table>` : `<p class="muted">${t('common.none')}</p>`}
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.enrichment')}</h2><span class="hint">${t('detail.enrichmentHint')}</span></div>
        <div class="card-body">
          <table class="ioc-table">
            <tr><td class="ioc-type">${t('enrich.host')}</td><td>${esc(alert.host || '—')}${asset ? `<div class="muted" style="font-size:11.5px">${esc(getLang() === 'ar' ? asset.roleAr : asset.role)}</div>` : ''}</td></tr>
            <tr><td class="ioc-type">${t('enrich.user')}</td><td>${esc(alert.user || '—')}${user ? `<div class="muted" style="font-size:11.5px">${esc(user.dept)}${user.privileged ? ' · ' + t('enrich.privileged') : ''}</div>` : ''}</td></tr>
            <tr><td class="ioc-type">${t('ticket.group')}</td><td>${esc(groupFor(alert))}</td></tr>
            <tr><td class="ioc-type">${t('common.priority')}</td><td>${esc(priorityFor(tr.severity))}</td></tr>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2>${t('detail.similar')}</h2><span class="hint">${t('detail.similarHint')}</span></div>
        <div class="card-body">
          ${related.length ? `<ul class="timeline">${related.map(a => {
            const rtr = triage(a, state.alerts);
            return `<li><time>${esc(fmtTime(a.ts))}</time><span><a href="#/alert/${encodeURIComponent(a.id)}">${esc(a.id)}</a> · ${esc(titleOf(a))} ${sevBadge(rtr.severity)}</span></li>`;
          }).join('')}</ul>` : `<p class="muted">${t('detail.none')}</p>`}
        </div>
      </section>
    </aside>
  </div>`;
}

/* ---------------- guide ---------------- */

export function guide(){
  const steps = [1, 2, 3, 4, 5, 6].map(n => `
    <div class="step">
      <div>
        <h3>${t(`guide.step${n}.t`)}</h3>
        <p>${t(`guide.step${n}.p`)}</p>
      </div>
    </div>`).join('');

  return `
  <div class="page-head">
    <div>
      <h1>${t('guide.title')}</h1>
      <p class="sub">${t('guide.sub')}</p>
    </div>
  </div>

  <div class="steps">${steps}</div>

  <div class="grid two-col" style="margin-block-start:16px">
    <section class="card card-pad">
      <h2 style="font-size:14px;margin-block-end:8px">${t('guide.engine')}</h2>
      <p class="muted" style="font-size:12.8px;line-height:1.65">${t('guide.engineBody')}</p>
      <p style="margin-block-start:10px"><a href="#/rules" style="font-size:12.5px">${t('action.openRules')} →</a></p>
      <div class="callout" style="margin-block-start:12px">
        <span>${t('guide.shortcuts')}</span>
      </div>
    </section>
    <section class="card card-pad">
      <h2 style="font-size:14px;margin-block-end:8px">${t('guide.works')}</h2>
      <p class="muted" style="font-size:12.8px;line-height:1.65">${t('guide.worksBody')}</p>
      <div class="callout warn" style="margin-block-start:12px">
        <span>${t('app.privacy')}</span>
      </div>
    </section>
  </div>`;
}

/* ---------------- rules & intel ---------------- */

const SIGNALS = [
  { w: WEIGHTS.maliciousIp, en: 'Source IP appears on the local intel table', ar: 'عنوان المصدر موجود في جدول المعلومات المحلي' },
  { w: WEIGHTS.maliciousDest, en: 'Destination IP appears on the local intel table', ar: 'عنوان الوجهة موجود في جدول المعلومات المحلي' },
  { w: WEIGHTS.tor, en: 'Traffic goes to a Tor exit node', ar: 'الاتصال يمر عبر عقدة خروج Tor' },
  { w: WEIGHTS.domainMalicious, en: 'Domain is listed as malicious', ar: 'النطاق مصنّف خبيثاً' },
  { w: WEIGHTS.domainSuspicious, en: 'Domain is listed as suspicious', ar: 'النطاق مصنّف مشبوهاً' },
  { w: WEIGHTS.hashMalicious, en: 'File hash matches a known-bad sample', ar: 'بصمة الملف مطابقة لعينة خبيثة معروفة' },
  { w: WEIGHTS.hashSuspicious, en: 'File hash matches a suspicious sample', ar: 'بصمة الملف مطابقة لعينة مشبوهة' },
  { w: WEIGHTS.criticalAsset, en: 'Alert is on a critical asset', ar: 'التنبيه على أصل حرج' },
  { w: WEIGHTS.highAsset, en: 'Alert is on a high-value asset', ar: 'التنبيه على أصل عالي الأهمية' },
  { w: WEIGHTS.privileged, en: 'Account is privileged or a service account', ar: 'الحساب مميز الصلاحيات أو حساب خدمة' },
  { w: WEIGHTS.offHours, en: 'Activity outside business hours (evenings, Fri, Sat)', ar: 'نشاط خارج ساعات العمل (مساءً، الجمعة، السبت)' },
  { w: WEIGHTS.volumeHigh, en: '1,000 or more events in the window', ar: '١٠٠٠ حدث أو أكثر في النافذة' },
  { w: WEIGHTS.volumeMid, en: '100 to 999 events in the window', ar: 'من ١٠٠ إلى ٩٩٩ حدثاً في النافذة' },
  { w: WEIGHTS.correlation, en: 'Another alert on the same host or account within an hour (max +12)', ar: 'تنبيه آخر على نفس الجهاز أو الحساب خلال ساعة (بحد أقصى +١٢)' },
  { w: WEIGHTS.authFail, en: 'Sender failed SPF or DMARC', ar: 'المرسل فشل في SPF أو DMARC' },
  { w: WEIGHTS.failThenSuccess, en: 'Repeated failures followed by a success', ar: 'محاولات فاشلة متكررة تلتها نجاح' },
  { w: WEIGHTS.ransomPattern, en: 'Files renamed to a ransom-note pattern', ar: 'ملفات أُعيدت تسميتها بنمط طلب فدية' },
  { w: WEIGHTS.beacon, en: 'Regular beacon interval to one destination', ar: 'اتصال دوري منتظم إلى وجهة واحدة' },
  { w: WEIGHTS.noMfa, en: 'Sign-in without multi-factor authentication', ar: 'تسجيل دخول بدون مصادقة متعددة العوامل' },
  { w: WEIGHTS.scannerAllowlist, en: 'Source is the allowlisted vulnerability scanner', ar: 'المصدر هو فاحص الثغرات في القائمة المسموحة' },
  { w: WEIGHTS.approvedSigner, en: 'Binary is signed by an approved corporate signer', ar: 'الملف موقّع من جهة معتمدة في الشركة' },
];

export function rules(state){
  const base = Object.entries(BASE_SCORE).sort((a, b) => b[1] - a[1]);
  const iocRows = (obj) => Object.entries(obj).map(([entry, v]) => `
    <tr>
      <td><code>${esc(entry.length > 34 ? entry.slice(0, 16) + '…' + entry.slice(-8) : entry)}</code></td>
      <td>${esc(v.allowlist ? t('enrich.allowlisted') : t('enrich.' + (v.rep || 'clean')))}</td>
      <td class="muted">${esc(v.label)}</td>
    </tr>`).join('');

  return `
  <div class="page-head">
    <div>
      <h1>${t('rules.title')}</h1>
      <p class="sub">${t('rules.sub')}</p>
    </div>
  </div>

  <div class="rules-grid">
    <section class="card">
      <div class="card-head"><h2>${t('rules.baseTitle')}</h2><span class="hint">${t('rules.baseHint')}</span></div>
      <div class="card-body">
        <table class="doc-table">
          <thead><tr><th>${t('rules.kindCol')}</th><th style="text-align:end">${t('rules.scoreCol')}</th></tr></thead>
          <tbody>${base.map(([k, v]) => `<tr><td>${esc(kindLabel(k))}</td><td class="num">${v}</td></tr>`).join('')}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><h2>${t('rules.thresholdsTitle')}</h2><span class="hint">${t('rules.signalsHint')}</span></div>
      <div class="card-body">
        <p class="muted" style="font-size:12.6px;line-height:1.65">${t('rules.thresholdsBody')}</p>
        <div class="chip-row" style="margin-block-start:12px">
          <span class="chip">${t('verdict.tp')} <code>≥ ${VERDICT_BANDS.tp}</code></span>
          <span class="chip">${t('verdict.suspicious')} <code>${VERDICT_BANDS.suspicious}–${VERDICT_BANDS.tp - 1}</code></span>
          <span class="chip">${t('verdict.fp')} <code>&lt; ${VERDICT_BANDS.suspicious}</code></span>
        </div>
        <h3 style="font-size:13px;margin-block-start:18px">${t('rules.confidenceTitle')}</h3>
        <p class="muted" style="font-size:12.6px;line-height:1.65;margin-block-start:6px">${t('rules.confidenceBody')}</p>
      </div>
    </section>
  </div>

  <section class="card" style="margin-block-start:14px">
    <div class="card-head"><h2>${t('rules.signalsTitle')}</h2><span class="hint">${t('rules.signalsHint')}</span></div>
    <div class="card-body">
      <table class="doc-table">
        <thead><tr><th>${t('rules.signal')}</th><th style="text-align:end">${t('rules.weight')}</th></tr></thead>
        <tbody>${SIGNALS.map(s => `<tr>
          <td>${esc(L(s.en, s.ar))}</td>
          <td class="num"><span class="weight-pill ${s.w > 0 ? 'pos' : s.w < 0 ? 'neg' : 'zero'}">${s.w > 0 ? '+' : ''}${s.w}</span></td>
        </tr>`).join('')}</tbody>
      </table>
    </div>
  </section>

  <div class="rules-grid">
    <section class="card">
      <div class="card-head"><h2>${t('rules.intelTitle')}</h2><span class="hint">${t('rules.intelHint')}</span></div>
      <div class="card-body">
        <p class="muted" style="font-size:12.4px;line-height:1.6;margin-block-end:10px">${t('rules.intelNote')}</p>
        <table class="doc-table">
          <thead><tr><th>${t('rules.entry')}</th><th>${t('rules.rep')}</th><th>${t('rules.note')}</th></tr></thead>
          <tbody>${iocRows(INTEL.ips)}${iocRows(INTEL.domains)}${iocRows(INTEL.hashes)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><h2>${t('rules.assetsTitle')}</h2><span class="hint">${t('rules.assetsHint')}</span></div>
      <div class="card-body">
        <table class="doc-table">
          <thead><tr><th>${t('rules.assetCol')}</th><th>${t('rules.roleCol')}</th><th style="text-align:end">${t('rules.critCol')}</th></tr></thead>
          <tbody>
            ${Object.entries(ASSETS).map(([name, a]) => `<tr>
              <td><code>${esc(name)}</code></td>
              <td class="muted">${esc(getLang() === 'ar' ? a.roleAr : a.role)}</td>
              <td class="num">${esc(t('sev.' + a.criticality))}</td>
            </tr>`).join('')}
            ${Object.entries(USERS).filter(([, u]) => u.privileged).map(([name, u]) => `<tr>
              <td><code>${esc(name)}</code></td>
              <td class="muted">${esc(u.dept)} · ${t('enrich.privileged')}</td>
              <td class="num">${esc(t('sev.high'))}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <div class="rules-grid">
    <section class="card card-pad">
      <h2 style="font-size:14px;margin-block-end:8px">${t('rules.dataTitle')}</h2>
      <p class="muted" style="font-size:12.6px;line-height:1.65">${t('rules.dataBody')}</p>
      <div class="decision-bar" style="margin-block-start:12px">
        <button class="btn btn-sm" type="button" data-action="export-json">${t('export.json')}</button>
        <button class="btn btn-sm btn-danger" type="button" data-action="clear-data">${t('action.clearData')}</button>
      </div>
    </section>

    <section class="card card-pad">
      <h2 style="font-size:14px;margin-block-end:8px">${t('rules.examplesTitle')}</h2>
      <p class="muted" style="font-size:12.6px;line-height:1.65">${t('rules.examplesBody')}</p>
      <p style="margin-block-start:12px"><button class="quiet-link" type="button" data-action="load-examples">${t('action.loadExamples')}</button></p>
    </section>
  </div>

  <section class="card card-pad" style="margin-block-start:14px">
    <h2 style="font-size:14px;margin-block-end:8px">${t('rules.limitTitle')}</h2>
    <p class="muted" style="font-size:12.6px;line-height:1.65">${t('rules.limitBody')}</p>
  </section>`;
}

/* ---------------- new alert form ---------------- */

export function addAlertModal(){
  const kinds = Object.keys(BASE_SCORE).sort();
  const now = new Date();
  const localNow = new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

  return `<div class="modal-backdrop" data-close-modal>
    <div class="modal" role="dialog" aria-modal="true" aria-label="${t('form.title')}">
      <div class="modal-head">
        <h2>${t('form.title')}</h2>
        <button class="icon-btn" type="button" data-close-modal aria-label="${t('action.close')}">✕</button>
      </div>
      <form id="newAlertForm" novalidate>
        <div class="modal-body">
          <p class="muted" style="font-size:12.5px;margin-block-end:14px">${t('form.subtitle')}</p>
          <div class="form-grid">
            <div class="field full">
              <label for="f-title">${t('form.titleLabel')}</label>
              <input id="f-title" name="title" type="text" placeholder="${t('form.titlePh')}" autocomplete="off">
            </div>
            <div class="field full">
              <label for="f-desc">${t('form.desc')}</label>
              <textarea id="f-desc" name="desc" placeholder="${t('form.descPh')}"></textarea>
            </div>
            <div class="field">
              <label for="f-source">${t('form.source')}</label>
              <input id="f-source" name="source" type="text" list="sourceList" placeholder="EDR" autocomplete="off">
              <datalist id="sourceList">${SOURCES.map(s => `<option value="${esc(s)}"></option>`).join('')}</datalist>
            </div>
            <div class="field">
              <label for="f-kind">${t('form.kind')} <span class="opt">· ${t('form.kindHint')}</span></label>
              <select id="f-kind" name="kind">
                ${kinds.map(k => `<option value="${k}">${esc(kindLabel(k))}</option>`).join('')}
              </select>
            </div>
            <div class="field">
              <label for="f-host">${t('form.host')}</label>
              <input id="f-host" name="host" type="text" placeholder="FIN-WS-014" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-user">${t('form.user')}</label>
              <input id="f-user" name="user" type="text" placeholder="m.alqahtani" autocomplete="off">
            </div>
            <div class="field full">
              <label for="f-process">${t('form.process')}</label>
              <input id="f-process" name="process" type="text" placeholder="winword.exe → powershell.exe -enc …" autocomplete="off">
            </div>

            <div class="full" style="border-block-start:1px solid var(--line);margin-block:4px"></div>
            <div class="full"><span class="eyebrow" style="font-size:10.5px">${t('form.indicators')}</span></div>

            <div class="field">
              <label for="f-srcip">${t('form.srcIp')}</label>
              <input id="f-srcip" name="srcIp" type="text" inputmode="text" placeholder="185.220.101.47" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-dstip">${t('form.dstIp')}</label>
              <input id="f-dstip" name="dstIp" type="text" placeholder="10.10.8.21" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-domain">${t('form.domain')}</label>
              <input id="f-domain" name="domain" type="text" placeholder="microsoft-login-secure.com" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-hash">${t('form.hash')}</label>
              <input id="f-hash" name="hash" type="text" placeholder="sha256…" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-url">${t('form.url')}</label>
              <input id="f-url" name="url" type="text" placeholder="https://…" autocomplete="off">
            </div>
            <div class="field">
              <label for="f-count">${t('form.count')}</label>
              <input id="f-count" name="count" type="number" min="1" value="1">
            </div>
            <div class="field">
              <label for="f-time">${t('form.time')}</label>
              <input id="f-time" name="ts" type="datetime-local" value="${localNow}">
            </div>
          </div>
          <p class="form-error" id="formError">${t('form.errTitle')}</p>
        </div>
        <div class="modal-foot">
          <button class="btn btn-ghost" type="button" data-close-modal>${t('action.cancel')}</button>
          <button class="btn btn-primary" type="submit">${t('action.create')}</button>
        </div>
      </form>
    </div>
  </div>`;
}

/* ---------------- report modal ---------------- */

export function reportModal(state, id, tab = 'report'){
  const alert = state.alerts.find(a => a.id === id);
  if (!alert) return '';
  const d = state.decisions[alert.id] || null;
  const text = tab === 'ticket' ? buildTicket(alert, d, state.alerts) : buildReport(alert, d, state.alerts);

  return `<div class="modal-backdrop" data-close-modal>
    <div class="modal" role="dialog" aria-modal="true" aria-label="${t('report.title')}">
      <div class="modal-head">
        <h2>${t('report.title')} · ${esc(alert.id)}</h2>
        <button class="icon-btn" data-close-modal aria-label="${t('action.close')}">✕</button>
      </div>
      <div class="modal-body">
        <div class="toolbar" style="margin-block-end:10px">
          <div class="segmented">
            <button type="button" data-tab="report" aria-pressed="${tab === 'report'}">${t('report.tabReport')}</button>
            <button type="button" data-tab="ticket" aria-pressed="${tab === 'ticket'}">${t('report.tabTicket')}</button>
          </div>
          <span class="spacer"></span>
          <span class="muted" style="font-size:11.5px">Markdown</span>
        </div>
        <pre class="report" id="reportText">${esc(text)}</pre>
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" data-copy="reportText">${t('action.copy')}</button>
        <button class="btn" data-download-report="${esc(alert.id)}" data-tab="${tab}">${t('report.download')}</button>
        <button class="btn btn-primary" data-close-modal>${t('action.close')}</button>
      </div>
    </div>
  </div>`;
}
