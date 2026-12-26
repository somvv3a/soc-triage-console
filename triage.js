/* Explainable L1 triage engine.
   Deterministic on purpose: the same alert always produces the same score,
   and every point of that score is attributable to a named signal. */

import { ASSETS, USERS, INTEL } from './data.js';

const BASE_SCORE = {
  ransomware: 82,
  'credential-dumping': 72,
  'cloud-root': 44,
  c2: 50,
  bec: 58,
  exfil: 58,
  'dns-tunnel': 52,
  'rdp-bruteforce': 52,
  powershell: 50,
  sqli: 44,
  phishing: 36,
  bruteforce: 36,
  'unsigned-binary': 42,
  'service-account': 36,
  'port-scan': 30,
};

const ACTIONS_BY_KIND = {
  ransomware: ['act.isolate', 'act.backup', 'act.escalate', 'act.hunt'],
  'credential-dumping': ['act.isolate', 'act.resetCreds', 'act.blockHash', 'act.escalate'],
  c2: ['act.isolate', 'act.blockIp', 'act.hunt', 'act.escalate'],
  phishing: ['act.quarantine', 'act.blockDomain', 'act.mfa', 'act.notifyUser'],
  bec: ['act.quarantine', 'act.blockDomain', 'act.notifyUser', 'act.escalate'],
  exfil: ['act.disableAccount', 'act.blockDomain', 'act.reviewLogs', 'act.escalate'],
  bruteforce: ['act.resetCreds', 'act.mfa', 'act.blockIp', 'act.reviewLogs'],
  'cloud-root': ['act.mfa', 'act.resetCreds', 'act.reviewLogs', 'act.escalate'],
  powershell: ['act.isolate', 'act.reviewLogs', 'act.hunt'],
  sqli: ['act.blockIp', 'act.reviewLogs', 'act.escalate'],
  'dns-tunnel': ['act.isolate', 'act.blockDomain', 'act.hunt'],
  'rdp-bruteforce': ['act.blockIp', 'act.reviewLogs', 'act.monitor'],
  'service-account': ['act.resetCreds', 'act.reviewLogs', 'act.escalate'],
  'unsigned-binary': ['act.changeCheck', 'act.reviewLogs'],
  'port-scan': ['act.changeCheck', 'act.monitor'],
};

const SUSPICIOUS_ACTIONS = ['act.reviewLogs', 'act.notifyUser', 'act.monitor'];
const FP_ACTIONS = ['act.closeFp', 'act.changeCheck', 'act.tuneRule'];

export function severityOf(score){
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 45) return 'medium';
  if (score >= 25) return 'low';
  return 'info';
}

export function verdictOf(score){
  if (score >= 65) return 'tp';
  if (score >= 40) return 'suspicious';
  return 'fp';
}

export function isOffHours(date){
  const h = date.getHours();
  const day = date.getDay(); // 0 Sun … 6 Sat
  const weekend = day === 5 || day === 6; // Fri/Sat in the region
  return weekend || h < 7 || h >= 18;
}

export function relatedAlerts(alert, all){
  const ts = new Date(alert.ts).getTime();
  return all.filter(a => a.id !== alert.id).filter(a => {
    const dt = Math.abs(new Date(a.ts).getTime() - ts);
    if (dt > 60 * 60 * 1000) return false;
    return (a.host && a.host === alert.host) || (a.user && a.user === alert.user);
  });
}

export function iocsFor(alert){
  const out = [];
  const push = (type, value) => {
    if (!value) return;
    const intel = type === 'ip' ? INTEL.ips[value]
      : type === 'domain' ? INTEL.domains[value]
      : type === 'hash' ? INTEL.hashes[value]
      : null;
    out.push({ type, value, intel: intel || null });
  };
  if (alert.host) out.push({ type: 'host', value: alert.host, intel: null });
  if (alert.user) out.push({ type: 'account', value: alert.user, intel: null });
  if (alert.process) out.push({ type: 'process', value: alert.process, intel: null });
  push('ip', alert.srcIp);
  push('ip', alert.dstIp);
  push('domain', alert.domain);
  push('hash', alert.hash);
  if (alert.url) out.push({ type: 'url', value: alert.url, intel: null });
  return out;
}

export function triage(alert, all = []){
  const evidence = [];
  let score = BASE_SCORE[alert.kind] ?? 45;

  const add = (weight, key, params = {}) => {
    if (!weight) return;
    score += weight;
    evidence.push({
      key, params, weight,
      kind: weight > 0 ? 'for' : 'against',
    });
  };

  evidence.push({
    key: 'ev.base',
    params: { kind: alert.kind.replace(/-/g, ' ') },
    weight: BASE_SCORE[alert.kind] ?? 45,
    kind: 'neutral',
  });

  const asset = ASSETS[alert.host];
  const user = USERS[alert.user];
  const when = new Date(alert.ts);

  // --- threat intel on the source ---
  const srcIntel = INTEL.ips[alert.srcIp];
  if (srcIntel && srcIntel.allowlist) {
    add(-45, 'ev.authorizedScanner', { ip: alert.srcIp });
  } else if (srcIntel && srcIntel.rep === 'malicious') {
    add(15, 'ev.maliciousIp', { ip: alert.srcIp, label: srcIntel.label });
  }

  // --- destination / C2 ---
  const dstIntel = INTEL.ips[alert.dstIp];
  if (dstIntel && dstIntel.rep === 'malicious') {
    add(12, 'ev.maliciousDest', { ip: alert.dstIp, label: dstIntel.label });
    if (/tor/i.test(dstIntel.label)) add(8, 'ev.torExit');
  }

  const domIntel = INTEL.domains[alert.domain];
  if (domIntel){
    if (domIntel.rep === 'malicious') add(14, 'ev.maliciousDomain', { domain: alert.domain, label: domIntel.label });
    else if (domIntel.rep === 'suspicious') add(7, 'ev.maliciousDomain', { domain: alert.domain, label: domIntel.label });
  }

  const hashIntel = INTEL.hashes[alert.hash];
  if (hashIntel){
    add(hashIntel.rep === 'malicious' ? 22 : 10, 'ev.maliciousHash', { label: hashIntel.label });
  }

  // --- asset and identity context ---
  if (asset && asset.criticality === 'critical') add(10, 'ev.criticalAsset', { host: alert.host, role: asset.role });
  else if (asset && asset.criticality === 'high') add(5, 'ev.criticalAsset', { host: alert.host, role: asset.role });

  if (user && user.privileged) add(8, 'ev.privilegedUser', { user: alert.user });

  if (isOffHours(when)) {
    const hh = String(when.getHours()).padStart(2, '0');
    const mm = String(when.getMinutes()).padStart(2, '0');
    add(6, 'ev.offHours', { time: `${hh}:${mm}` });
  }

  // --- volume and correlation ---
  if (alert.count >= 1000) add(8, 'ev.highVolume', { count: alert.count });
  else if (alert.count >= 100) add(5, 'ev.highVolume', { count: alert.count });

  const related = relatedAlerts(alert, all);
  if (related.length) add(Math.min(12, related.length * 6), 'ev.correlation', { n: related.length, host: alert.host });

  // --- mitigating context ---
  if (alert.signer && INTEL.signers[alert.signer]?.approved) {
    add(-35, 'ev.signedTool', { signer: alert.signer });
  }

  // --- detection-specific signals ---
  if (alert.authFail) add(7, 'ev.authFail');
  if (alert.failThenSuccess) add(8, 'ev.failThenSuccess', { count: alert.count - 1 });
  if (alert.kind === 'ransomware') add(10, 'ev.ransomPattern');
  if (alert.beaconSeconds) add(7, 'ev.beacon', { n: alert.beaconSeconds });
  if (alert.noMfa) add(6, 'ev.mfaMissing');

  const hasIntel = Boolean(srcIntel || dstIntel || domIntel || hashIntel);
  if (!hasIntel) evidence.push({ key: 'ev.noIntel', params: {}, weight: 0, kind: 'neutral' });

  score = Math.max(0, Math.min(100, Math.round(score)));

  const severity = severityOf(score);
  const verdict = verdictOf(score);
  const forCount = evidence.filter(e => e.kind === 'for').length;

  let confidence = Math.min(96, 58 + forCount * 7);
  if (verdict === 'fp' && evidence.some(e => e.key === 'ev.authorizedScanner')) confidence = 92;
  if (verdict === 'fp' && evidence.some(e => e.key === 'ev.signedTool')) confidence = 88;
  if (forCount <= 1) confidence = Math.min(confidence, 62);

  const actionKeys = verdict === 'fp' ? FP_ACTIONS
    : verdict === 'suspicious' ? SUSPICIOUS_ACTIONS
    : (ACTIONS_BY_KIND[alert.kind] || ['act.reviewLogs', 'act.escalate']);

  const actions = actionKeys.map(key => ({
    key,
    params: { host: alert.host, ip: alert.srcIp || alert.dstIp || '', domain: alert.domain || '', hash: alert.hash || '', user: alert.user || '' },
  }));

  return {
    score, severity, verdict, confidence,
    evidence,
    actions,
    iocs: iocsFor(alert),
    related: related.map(a => a.id),
    mitre: alert.technique || null,
    asset: asset || null,
    user: user || null,
  };
}

/* Analyst decision wins over the engine for display, but the engine verdict
   stays visible so the two can be compared. */
export function effectiveVerdict(engine, decision){
  return decision?.verdict || engine.verdict;
}
export function effectiveSeverity(engine, decision){
  return decision?.verdict ? engine.severity : engine.severity;
}
