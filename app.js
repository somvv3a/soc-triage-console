/* App shell: routing, i18n application, events, import/export. */

import { setLang, getLang, t, isRTL, fmtNum } from './i18n.js';
import { triage } from './triage.js';
import { loadState, saveState, freshState, starterState, clearState, parseImport, createAlert, toCSV, toJSON, computeStats } from './store.js';
import { buildReport, buildTicket, buildAllReports } from './report.js';
import * as ui from './ui.js';

const root = document.documentElement;
const viewEl = document.getElementById('view');
const modalRoot = document.getElementById('modalRoot');
const toastRoot = document.getElementById('toastRoot');
const navCount = document.getElementById('navCount');
const searchEl = document.getElementById('search');
const fileInput = document.getElementById('fileInput');
const sidebar = document.getElementById('sidebar');

let state = loadState();
if (!state){
  const browserLang = (navigator.language || 'en').toLowerCase().startsWith('ar') ? 'ar' : 'en';
  state = freshState(browserLang);
  saveState(state);
}
state.notes = state.notes || {};

const filters = { status: 'all', severity: 'all', source: 'all', q: '' };
let modal = null;
let selectedIndex = 0;

/* ---------------- language ---------------- */

function applyLang(){
  setLang(state.lang);
  root.lang = getLang();
  root.dir = isRTL() ? 'rtl' : 'ltr';
  document.title = `${t('app.title')} · ${t('app.subtitle')}`;

  document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-attr]').forEach(el => {
    const [attr, key] = el.dataset.i18nAttr.split(':');
    el.setAttribute(attr, t(key));
  });
  const current = document.querySelector('.lang-current');
  const other = document.querySelector('.lang-other');
  if (current && other){
    current.textContent = getLang() === 'ar' ? 'ع' : 'EN';
    other.textContent = getLang() === 'ar' ? 'EN' : 'ع';
  }
  document.getElementById('langBtn').setAttribute('aria-label', getLang() === 'ar' ? 'Switch to English' : 'التبديل إلى العربية');
}

/* ---------------- routing ---------------- */

function route(){
  const hash = location.hash.replace(/^#\/?/, '');
  const parts = hash.split('/').filter(Boolean);
  if (!parts.length) return { name: 'dashboard' };
  if (parts[0] === 'inbox') return { name: 'inbox' };
  if (parts[0] === 'guide') return { name: 'guide' };
  if (parts[0] === 'rules') return { name: 'rules' };
  if (parts[0] === 'alert' && parts[1]) return { name: 'alert', id: decodeURIComponent(parts[1]) };
  return { name: 'dashboard' };
}

function render(){
  const r = route();
  let html = '';
  if (r.name === 'inbox') html = ui.inbox(state, filters);
  else if (r.name === 'guide') html = ui.guide();
  else if (r.name === 'rules') html = ui.rules(state);
  else if (r.name === 'alert') html = ui.detail(state, r.id);
  else html = ui.dashboard(state);

  viewEl.innerHTML = html;
  viewEl.classList.remove('view-enter');
  void viewEl.offsetWidth;
  viewEl.classList.add('view-enter');

  document.querySelectorAll('.nav-item').forEach(btn => {
    const target = btn.dataset.view;
    const active = (target === 'inbox' && (r.name === 'inbox' || r.name === 'alert'))
      || (target === r.name);
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });

  const stats = computeStats(state);
  navCount.textContent = fmtNum(stats.open);
  navCount.hidden = stats.open === 0;

  if (r.name === 'inbox'){
    selectedIndex = Math.min(selectedIndex, Math.max(0, viewEl.querySelectorAll('tbody tr').length - 1));
    markSelected();
  }
  window.scrollTo({ top: 0, behavior: 'instant' in window ? 'instant' : 'auto' });
}

function renderModal(){
  if (!modal){ modalRoot.innerHTML = ''; document.body.style.overflow = ''; return; }
  modalRoot.innerHTML = modal.type === 'add'
    ? ui.addAlertModal()
    : ui.reportModal(state, modal.id, modal.tab);
  document.body.style.overflow = 'hidden';
  if (modal.type === 'add'){
    const first = document.getElementById('f-title');
    if (first) setTimeout(() => first.focus(), 30);
  }
}

/* ---------------- helpers ---------------- */

function toast(msg, kind = 'ok'){
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  toastRoot.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateY(6px)'; }, 2400);
  setTimeout(() => el.remove(), 2800);
}

function download(filename, text, type = 'text/plain'){
  const blob = new Blob([text], { type: `${type};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function todayStamp(){
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

async function copyText(text){
  try {
    await navigator.clipboard.writeText(text);
    toast(t('report.copied'));
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); toast(t('report.copied')); }
    catch { toast(t('report.copyFailed'), 'err'); }
    ta.remove();
  }
}

/* ---------------- decisions ---------------- */

function decide(id, action){
  const alert = state.alerts.find(a => a.id === id);
  if (!alert) return;
  const tr = triage(alert, state.alerts);
  const noteEl = document.getElementById('analystNote');
  const note = noteEl ? noteEl.value.trim() : (state.decisions[id]?.note || '');

  if (action === 'reopen'){
    delete state.decisions[id];
    saveState(state);
    render();
    toast(t('toast.decision'));
    return;
  }

  let status = 'review';
  let verdict = tr.verdict;
  if (action === 'escalate'){ status = 'escalated'; verdict = 'tp'; }
  else if (action === 'fp'){ status = 'closed'; verdict = 'fp'; }
  else if (action === 'accept'){ status = tr.verdict === 'fp' ? 'closed' : 'review'; verdict = tr.verdict; }

  state.decisions[id] = { status, verdict, note, at: new Date().toISOString() };
  saveState(state);
  render();
  toast(t('toast.decision'));
}

function saveNote(id, value){
  const existing = state.decisions[id];
  if (existing){
    existing.note = value;
  } else {
    const alert = state.alerts.find(a => a.id === id);
    if (!alert) return;
    const tr = triage(alert, state.alerts);
    state.decisions[id] = { status: 'new', verdict: tr.verdict, note: value, at: new Date().toISOString() };
  }
  saveState(state);
}

/* ---------------- import / export ---------------- */

function handleImport(file){
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const incoming = parseImport(String(reader.result || ''), file.name);
      if (!incoming.length) throw new Error('no alerts found');
      const existingIds = new Set(state.alerts.map(a => a.id));
      let added = 0;
      for (const a of incoming){
        let id = a.id;
        let n = 1;
        while (existingIds.has(id)){ id = `${a.id}-${++n}`; }
        existingIds.add(id);
        state.alerts.push({ ...a, id });
        added++;
      }
      saveState(state);
      render();
      toast(t('toast.imported', { n: fmtNum(added) }));
    } catch (err){
      toast(t('toast.importFailed', { msg: err.message }), 'err');
    }
  };
  reader.readAsText(file);
}

function runExport(kind){
  document.getElementById('exportMenu').hidden = true;
  if (kind === 'json'){
    if (!state.alerts.length) return toast(t('toast.noAlerts'), 'err');
    download(`soc-triage-${todayStamp()}.json`, toJSON(state), 'application/json');
    toast(t('toast.exported'));
  } else if (kind === 'csv'){
    if (!state.alerts.length) return toast(t('toast.noAlerts'), 'err');
    download(`soc-queue-${todayStamp()}.csv`, toCSV(state.alerts, state.decisions, t), 'text/csv');
    toast(t('toast.exported'));
  } else if (kind === 'reports'){
    const md = buildAllReports(state);
    if (!md) return toast(t('toast.noReports'), 'err');
    download(`soc-triage-reports-${todayStamp()}.md`, md, 'text/markdown');
    toast(t('toast.exported'));
  }
}

/* ---------------- events ---------------- */

document.addEventListener('click', (ev) => {
  const navBtn = ev.target.closest('[data-view]');
  if (navBtn){
    location.hash = `#/${navBtn.dataset.view}`;
    sidebar.classList.remove('open');
    return;
  }

  const navBack = ev.target.closest('[data-nav]');
  if (navBack){ location.hash = `#/${navBack.dataset.nav}`; return; }

  const row = ev.target.closest('tbody tr[data-id]');
  if (row && !ev.target.closest('a')){ location.hash = `#/alert/${encodeURIComponent(row.dataset.id)}`; return; }

  const filterBtn = ev.target.closest('[data-filter="status"]');
  if (filterBtn){
    filters.status = filterBtn.dataset.value;
    render();
    return;
  }

  const decideBtn = ev.target.closest('[data-decide]');
  if (decideBtn){ decide(decideBtn.dataset.id, decideBtn.dataset.decide); return; }

  const reportBtn = ev.target.closest('[data-report]');
  if (reportBtn){ modal = { type: 'report', id: reportBtn.dataset.report, tab: 'report' }; renderModal(); return; }

  const actionBtn = ev.target.closest('[data-action]');
  if (actionBtn){ runAction(actionBtn.dataset.action); return; }

  const tabBtn = ev.target.closest('[data-tab]:not([data-download-report])');
  if (tabBtn && modal){ modal.tab = tabBtn.dataset.tab; renderModal(); return; }

  const copyBtn = ev.target.closest('[data-copy]');
  if (copyBtn){
    const src = document.getElementById(copyBtn.dataset.copy);
    if (src) copyText(src.textContent);
    return;
  }

  const dlBtn = ev.target.closest('[data-download-report]');
  if (dlBtn){
    const id = dlBtn.dataset.downloadReport;
    const alert = state.alerts.find(a => a.id === id);
    if (!alert) return;
    const d = state.decisions[id] || null;
    const text = dlBtn.dataset.tab === 'ticket' ? buildTicket(alert, d, state.alerts) : buildReport(alert, d, state.alerts);
    download(`${id}-${dlBtn.dataset.tab}.md`, text, 'text/markdown');
    toast(t('toast.exported'));
    return;
  }

  const closer = ev.target.closest('[data-close-modal]');
  if (closer){
    const isBackdrop = closer.classList.contains('modal-backdrop');
    if (isBackdrop && ev.target !== closer) return;
    modal = null;
    renderModal();
    return;
  }

  const exportBtn = ev.target.closest('[data-export]');
  if (exportBtn){ runExport(exportBtn.dataset.export); return; }

  if (!ev.target.closest('.menu-wrap')){
    const menu = document.getElementById('exportMenu');
    if (menu) menu.hidden = true;
  }
});

document.addEventListener('change', (ev) => {
  const sel = ev.target.closest('select[data-filter]');
  if (sel){
    filters[sel.dataset.filter] = sel.value;
    render();
  }
});

document.addEventListener('input', (ev) => {
  if (ev.target.id === 'analystNote'){
    clearTimeout(ev.target._noteTimer);
    const id = route().id;
    ev.target._noteTimer = setTimeout(() => saveNote(id, ev.target.value.trim()), 600);
  }
});

searchEl.addEventListener('input', () => {
  filters.q = searchEl.value;
  if (route().name !== 'inbox' && searchEl.value.trim()) location.hash = '#/inbox';
  else render();
});

document.getElementById('importBtn').addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => {
  const file = fileInput.files && fileInput.files[0];
  if (file) handleImport(file);
  fileInput.value = '';
});

document.getElementById('exportBtn').addEventListener('click', (ev) => {
  ev.stopPropagation();
  const menu = document.getElementById('exportMenu');
  menu.hidden = !menu.hidden;
});

function runAction(action){
  if (action === 'add-alert'){
    modal = { type: 'add' };
    renderModal();
    return;
  }
  if (action === 'import'){ fileInput.click(); return; }
  if (action === 'export-json'){ runExport('json'); return; }
  if (action === 'load-examples'){
    if (state.alerts.length){
      toast(t('rules.noExamples'), 'err');
      return;
    }
    state = starterState(state);
    saveState(state);
    render();
    toast(t('rules.loaded'));
    return;
  }
  if (action === 'clear-data'){
    const msg = getLang() === 'ar'
      ? 'مسح كل التنبيهات والقرارات والملاحظات؟ لا يمكن التراجع.'
      : 'Clear every alert, decision and note? This cannot be undone.';
    if (!window.confirm(msg)) return;
    clearState();
    state = freshState(state.lang);
    saveState(state);
    filters.status = 'all'; filters.severity = 'all'; filters.source = 'all'; filters.q = '';
    searchEl.value = '';
    location.hash = '#/dashboard';
    render();
    toast(t('rules.cleared'));
  }
}

document.getElementById('addBtn').addEventListener('click', () => {
  modal = { type: 'add' };
  renderModal();
});

document.addEventListener('submit', (ev) => {
  const form = ev.target.closest('#newAlertForm');
  if (!form) return;
  ev.preventDefault();
  const data = Object.fromEntries(new FormData(form).entries());
  const errEl = document.getElementById('formError');
  if (!String(data.title || '').trim()){
    if (errEl) errEl.classList.add('show');
    const titleEl = document.getElementById('f-title');
    if (titleEl) titleEl.focus();
    return;
  }
  const alert = createAlert(data, state.alerts);
  state.alerts.push(alert);
  saveState(state);
  modal = null;
  renderModal();
  location.hash = `#/alert/${encodeURIComponent(alert.id)}`;
  render();
  toast(t('form.created', { id: alert.id }));
});

document.getElementById('langBtn').addEventListener('click', () => {
  state.lang = getLang() === 'ar' ? 'en' : 'ar';
  saveState(state);
  applyLang();
  render();
  if (modal) renderModal();
});

document.getElementById('menuBtn').addEventListener('click', () => sidebar.classList.toggle('open'));

window.addEventListener('hashchange', () => { modal = null; renderModal(); render(); });

function markSelected(){
  const rows = [...viewEl.querySelectorAll('tbody tr')];
  rows.forEach((r, i) => r.setAttribute('aria-selected', String(i === selectedIndex)));
}

document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape'){
    if (modal){ modal = null; renderModal(); return; }
    if (route().name === 'alert'){ location.hash = '#/inbox'; return; }
    if (sidebar.classList.contains('open')) sidebar.classList.remove('open');
    return;
  }
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || '');
  if (typing) return;

  if (route().name !== 'inbox') return;
  const rows = [...viewEl.querySelectorAll('tbody tr')];
  if (!rows.length) return;

  if (ev.key === 'j' || ev.key === 'ArrowDown'){
    ev.preventDefault();
    selectedIndex = Math.min(rows.length - 1, selectedIndex + 1);
    markSelected();
    rows[selectedIndex].scrollIntoView({ block: 'nearest' });
  } else if (ev.key === 'k' || ev.key === 'ArrowUp'){
    ev.preventDefault();
    selectedIndex = Math.max(0, selectedIndex - 1);
    markSelected();
    rows[selectedIndex].scrollIntoView({ block: 'nearest' });
  } else if (ev.key === 'Enter' && rows[selectedIndex]){
    location.hash = `#/alert/${encodeURIComponent(rows[selectedIndex].dataset.id)}`;
  }
});

/* ---------------- boot ---------------- */

applyLang();
if (!location.hash) location.hash = '#/dashboard';
render();
