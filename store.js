/* State, persistence, import/export. No network calls anywhere in this file. */

import { buildSampleAlerts, SEED_DECISIONS } from './data.js';
import { triage, severityOf, verdictOf } from './triage.js';

const KEY = 'soc-triage-console-v2';

export function freshState(lang = 'en'){
  const now = Date.now();
  return {
    version: 2,
    lang,
    alerts: [],
    decisions: {},
    updatedAt: new Date(now).toISOString(),
  };
}

/* Starter examples are opt-in from Rules & intel, never loaded on first open. */
export function starterState(state){
  const now = Date.now();
  return {
    ...state,
    alerts: buildSampleAlerts(now),
    decisions: structuredClone(SEED_DECISIONS),
  };
}

export function nextAlertId(alerts){
  let max = 1000;
  for (const a of alerts){
    const m = /^ALT-(\d+)$/.exec(a.id || '');
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `ALT-${max + 1}`;
}

/* Builds an alert from the manual entry form. Same shape as an imported one,
   so it goes through exactly the same triage path. */
export function createAlert(input, alerts){
  const alert = {
    id: nextAlertId(alerts),
    ts: input.ts ? new Date(input.ts).toISOString() : new Date().toISOString(),
    source: (input.source || '').trim() || 'Manual entry',
    title: (input.title || '').trim() || 'Untitled alert',
    desc: (input.desc || '').trim(),
    kind: input.kind || 'service-account',
    host: (input.host || '').trim(),
    user: (input.user || '').trim(),
    process: (input.process || '').trim(),
    srcIp: (input.srcIp || '').trim(),
    dstIp: (input.dstIp || '').trim(),
    domain: (input.domain || '').trim(),
    hash: (input.hash || '').trim(),
    url: (input.url || '').trim(),
    count: Math.max(1, Number(input.count) || 1),
    technique: input.technique || null,
    sample: false,
    manual: true,
  };
  return alert;
}

export function loadState(){
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.alerts)) return null;
    parsed.decisions = parsed.decisions || {};
    return parsed;
  } catch {
    return null;
  }
}

export function saveState(state){
  try {
    state.updatedAt = new Date().toISOString();
    localStorage.setItem(KEY, JSON.stringify(state));
    return true;
  } catch {
    return false;
  }
}

export function clearState(){
  try { localStorage.removeItem(KEY); } catch { /* ignore */ }
}

/* ---------- normalisation ---------- */

const KIND_HINTS = [
  [/ransom|encrypt/i, 'ransomware'],
  [/lsass|mimikatz|credential dump/i, 'credential-dumping'],
  [/phish|credential harvest|lookalike/i, 'phishing'],
  [/invoice|bec|bank detail|impersonat/i, 'bec'],
  [/beacon|tor exit|c2|command.and.control/i, 'c2'],
  [/brute|password spray|spraying/i, 'bruteforce'],
  [/rdp/i, 'rdp-bruteforce'],
  [/sql injection|sqli|union select/i, 'sqli'],
  [/port scan|port sweep|discovery scan/i, 'port-scan'],
  [/exfil|upload.*cloud|dlp/i, 'exfil'],
  [/powershell|encoded command/i, 'powershell'],
  [/dns|tunnel/i, 'dns-tunnel'],
  [/unsigned|temp directory/i, 'unsigned-binary'],
  [/root account|cloud account|aws/i, 'cloud-root'],
  [/service account/i, 'service-account'],
];

function inferKind(a){
  if (a.kind) return String(a.kind).toLowerCase().replace(/\s+/g, '-');
  const hay = `${a.title || ''} ${a.desc || ''} ${a.technique?.name || ''}`;
  for (const [re, kind] of KIND_HINTS) if (re.test(hay)) return kind;
  return 'service-account';
}

function pick(obj, keys){
  for (const k of keys){
    const v = obj[k];
    if (v !== undefined && v !== null && String(v).trim() !== '') return v;
  }
  return '';
}

export function normalizeAlert(raw, index){
  const tsRaw = pick(raw, ['ts', 'timestamp', 'time', 'date', 'datetime', 'created_at']);
  let ts;
  if (tsRaw) {
    const d = new Date(tsRaw);
    ts = isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
  } else {
    ts = new Date().toISOString();
  }
  const techniqueId = String(pick(raw, ['technique', 'technique_id', 'mitre', 'mitre_id']) || '');
  const technique = raw.technique && typeof raw.technique === 'object' ? raw.technique
    : techniqueId ? { id: techniqueId, tactic: String(pick(raw, ['tactic', 'tactic_id']) || 'execution'), name: String(pick(raw, ['technique_name']) || techniqueId) }
    : null;

  const alert = {
    id: String(pick(raw, ['id', 'alert_id', 'alertId', 'uid']) || `IMP-${Date.now().toString(36).slice(-4)}-${index + 1}`),
    ts,
    source: String(pick(raw, ['source', 'sensor', 'product', 'detector']) || 'Imported'),
    title: String(pick(raw, ['title', 'name', 'alert', 'rule', 'summary']) || 'Imported alert'),
    desc: String(pick(raw, ['desc', 'description', 'details', 'message']) || ''),
    host: String(pick(raw, ['host', 'hostname', 'asset', 'device', 'computer']) || ''),
    user: String(pick(raw, ['user', 'username', 'account', 'user_name']) || ''),
    srcIp: String(pick(raw, ['src_ip', 'source_ip', 'src', 'source_address']) || ''),
    dstIp: String(pick(raw, ['dst_ip', 'dest_ip', 'destination_ip', 'dst', 'destination']) || ''),
    domain: String(pick(raw, ['domain', 'hostname_fqdn', 'fqdn']) || ''),
    hash: String(pick(raw, ['hash', 'sha256', 'file_hash', 'md5']) || ''),
    url: String(pick(raw, ['url', 'uri']) || ''),
    process: String(pick(raw, ['process', 'process_name', 'image']) || ''),
    count: Number(pick(raw, ['count', 'events', 'event_count', 'hits']) || 1) || 1,
    severityHint: String(pick(raw, ['severity', 'severity_hint', 'priority']) || '').toLowerCase(),
    technique,
    sample: false,
  };
  alert.kind = inferKind(alert);
  return alert;
}

/* ---------- import ---------- */

function parseCSV(text){
  const rows = [];
  let row = [], field = '', inQuotes = false;
  const src = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  for (let i = 0; i < src.length; i++){
    const c = src[i];
    if (inQuotes){
      if (c === '"' && src[i + 1] === '"'){ field += '"'; i++; }
      else if (c === '"') inQuotes = false;
      else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ','){ row.push(field); field = ''; }
    else if (c === '\n'){ row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field.length || row.length){ row.push(field); rows.push(row); }
  return rows.filter(r => r.some(c => String(c).trim() !== ''));
}

export function parseImport(text, filename = ''){
  const trimmed = text.trim();
  if (!trimmed) throw new Error('empty file');

  if (trimmed.startsWith('{') || trimmed.startsWith('[')){
    const data = JSON.parse(trimmed);
    const list = Array.isArray(data) ? data
      : Array.isArray(data.alerts) ? data.alerts
      : Array.isArray(data.items) ? data.items
      : null;
    if (!list) throw new Error('expected an array or an object with an "alerts" array');
    return list.map(normalizeAlert);
  }

  if (/\.csv$/i.test(filename) || trimmed.includes(',')){
    const rows = parseCSV(trimmed);
    if (rows.length < 2) throw new Error('CSV needs a header row and at least one alert');
    const header = rows[0].map(h => h.trim().toLowerCase().replace(/\s+/g, '_'));
    const objects = rows.slice(1).map(r => {
      const obj = {};
      header.forEach((h, i) => { if (h) obj[h] = r[i] ?? ''; });
      return obj;
    });
    return objects.map(normalizeAlert);
  }

  throw new Error('unrecognised file format (use JSON or CSV)');
}

/* ---------- export ---------- */

export function toCSV(alerts, decisions, t){
  const head = ['id', 'timestamp', 'source', 'title', 'host', 'user', 'severity', 'verdict', 'score', 'status', 'technique', 'src_ip', 'dst_ip', 'domain'];
  const lines = [head.join(',')];
  for (const a of alerts){
    const tr = triage(a, alerts);
    const d = decisions[a.id];
    const row = [
      a.id, a.ts, a.source, a.title, a.host, a.user,
      t(`sev.${tr.severity}`), t(`verdict.${d?.verdict || tr.verdict}`),
      tr.score, t(`status.${d?.status || 'new'}`),
      a.technique?.id || '', a.srcIp, a.dstIp, a.domain,
    ];
    lines.push(row.map(v => {
      const s = String(v ?? '');
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    }).join(','));
  }
  return lines.join('\n');
}

export function toJSON(state){
  return JSON.stringify({
    exportedAt: new Date().toISOString(),
    tool: 'SOC Triage Console',
    alerts: state.alerts,
    decisions: state.decisions,
  }, null, 2);
}

/* ---------- dashboard stats ---------- */

export function computeStats(state){
  const { alerts, decisions } = state;
  const rows = alerts.map(a => {
    const tr = triage(a, alerts);
    const d = decisions[a.id] || null;
    const status = d?.status || 'new';
    const verdict = d?.verdict || tr.verdict;
    return { alert: a, tr, decision: d, status, verdict, severity: tr.severity };
  });

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byVerdict = { tp: 0, suspicious: 0, fp: 0 };
  const bySource = {};
  const byTactic = {};
  const byStatus = { new: 0, review: 0, escalated: 0, closed: 0 };

  let open = 0, criticalOpen = 0, fpClosed = 0, reviewed = 0, agreed = 0;

  for (const r of rows){
    bySeverity[r.severity]++;
    byVerdict[r.verdict]++;
    byStatus[r.status]++;
    bySource[r.alert.source] = (bySource[r.alert.source] || 0) + 1;
    const tactic = r.alert.technique?.tactic;
    if (tactic && r.status !== 'closed') byTactic[tactic] = (byTactic[tactic] || 0) + 1;

    if (r.status !== 'closed') open++;
    if (r.status !== 'closed' && (r.severity === 'critical' || r.severity === 'high')) criticalOpen++;
    if (r.status === 'closed' && r.verdict === 'fp') fpClosed++;
    if (r.decision && r.decision.status !== 'new'){ reviewed++; if (r.decision.verdict === r.tr.verdict) agreed++; }
  }

  // hourly volume, oldest -> newest
  const now = Date.now();
  const buckets = new Array(24).fill(0);
  for (const a of alerts){
    const hoursAgo = Math.floor((now - new Date(a.ts).getTime()) / 3600000);
    if (hoursAgo >= 0 && hoursAgo < 24) buckets[23 - hoursAgo]++;
  }

  return {
    rows,
    total: alerts.length,
    open,
    criticalOpen,
    fpClosed,
    reviewed,
    precision: reviewed ? Math.round((agreed / reviewed) * 100) : null,
    bySeverity, byVerdict, bySource, byTactic, byStatus, buckets,
  };
}

export function statusOf(decision){ return decision?.status || 'new'; }
export function verdictOfRow(decision, engineVerdict){ return decision?.verdict || engineVerdict; }
export { severityOf, verdictOf };
