/* Endpoint Auditor: dependency-free local interface. All untrusted text is escaped. */
'use strict';

const paths = {
  shield: '<path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z"/><path d="m8.5 12 2.3 2.3 4.7-5"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  monitor: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/>',
  apps: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M3 9h18M9 9v12m5-8h3m-3 4h3"/>',
  bug: '<path d="M8 8a4 4 0 0 1 8 0v7a4 4 0 0 1-8 0V8Zm4 1v10M5 6l3 3m11-3-3 3M3 12h5m8 0h5M5 20l4-3m10 3-4-3M10 3l2 2 2-2"/>',
  calendar: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 3v4m10-4v4M3 11h18m-13 4h2m4 0h2m-8 3h2"/>',
  checklist: '<rect x="5" y="4" width="15" height="17" rx="2"/><path d="M9 4V2h7v2m-7 7 1.5 1.5L14 9m-5 8h7"/>',
  file: '<path d="M14 3H5v18h14V8l-5-5Zm0 0v5h5M8 12h8m-8 4h6"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9ZM10 21h4"/>',
  chevron: '<path d="m9 5 7 7-7 7"/>',
  down: '<path d="m6 9 6 6 6-6"/>',
  chevrons: '<path d="m8 8 4-4 4 4m-8 8 4 4 4-4"/>',
  upload: '<path d="M12 16V3m-5 5 5-5 5 5M4 15v6h16v-6"/>',
  download: '<path d="M12 3v13m-5-5 5 5 5-5M4 16v5h16v-5"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  external: '<path d="M14 3h7v7m-9 2 9-9M10 3H3v18h18v-7"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 4 2c-1 .7-1.5 1-1.5 3m0 3h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  alert: '<path d="m12 3 10 18H2L12 3Zm0 6v5m0 3h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/>',
  close: '<path d="m6 6 12 12M6 18 18 6"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
  layers: '<path d="m12 3 10 6-10 6L2 9l10-6Zm-10 12 10 6 10-6M2 12l10 6 10-6"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8L3 5Z"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  refresh: '<path d="M20 8a8 8 0 0 0-14-3L3 8m0-5v5h5m-4 8a8 8 0 0 0 14 3l3-3m0 5v-5h-5"/>',
  code: '<path d="m8 6-6 6 6 6m8-12 6 6-6 6m-3-15-2 18"/>',
};
const icon = name => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] || paths.file}</svg>`;
const esc = value => String(value ?? '').replace(/[\u202a-\u202e\u2066-\u2069]/g, c => `\\u${c.charCodeAt(0).toString(16)}`).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = id => document.getElementById(id);
const state = { data: null, page: 'overview', search: '', asset: 'all', status: 'all', index: 1, imported: null };
const sections = [
  ['overview', 'grid', 'Fleet overview'], ['endpoints', 'monitor', 'Endpoints'],
  ['applications', 'apps', 'Application control'], ['vulnerabilities', 'bug', 'Vulnerabilities'],
  ['patches', 'calendar', 'Patch planner'], ['baseline', 'checklist', 'Baseline audit'],
  ['reports', 'file', 'Audit reports'],
];
let toastTimer;
function toast(message) { $('toast').textContent = message; $('toast').classList.add('visible'); clearTimeout(toastTimer); toastTimer = setTimeout(() => $('toast').classList.remove('visible'), 4000); }
function hydrateIcons(root = document) { root.querySelectorAll('[data-icon]').forEach(el => { el.innerHTML = icon(el.dataset.icon); }); }
function friendly(value) { return String(value).split(':').map(part => part.replace(/(^|[ _-])\w/g, c => c.toUpperCase())).join(' '); }
function displayDate(value) { return new Intl.DateTimeFormat('en-GB', {day:'numeric',month:'short',year:'numeric',timeZone:'UTC'}).format(new Date(`${value}T00:00:00Z`)); }
function sourceIsReference() { return Boolean(state.data.reference); }
function assetById(id) { return state.data.inputs.assets.find(a => a.asset_id === id); }
function scope(rows) { return rows.filter(row => state.asset === 'all' || row.asset_id === state.asset); }
function searched(rows, predicate = row => JSON.stringify(row)) { const query = state.search.toLocaleLowerCase(); return rows.filter(row => predicate(row).toLocaleLowerCase().includes(query)); }
function badge(label, kind = 'neutral', dot = false) { return `<span class="badge ${esc(kind)}">${dot ? '<i class="badge-dot"></i>' : ''}${esc(label)}</span>`; }
function severity(f) { return f.cvss >= 9 ? 'critical' : f.cvss >= 7 ? 'high' : 'medium'; }
function byRisk(a, b) { return (b.exploitation === 'active') - (a.exploitation === 'active') || b.cvss - a.cvss || a.finding_id.localeCompare(b.finding_id); }
function productLogo(name, n = 0) { return `<span class="product-logo ${['','blue','purple'][n % 3]}">${esc(name.split(':').map(x => x[0]).join('').slice(0,2).toUpperCase())}</span>`; }
function assetOptions() { return `<option value="all">All endpoints</option>${state.data.inputs.assets.map(a => `<option value="${esc(a.asset_id)}" ${state.asset === a.asset_id ? 'selected' : ''}>${esc(a.hostname)}</option>`).join('')}`; }
function assetSelect() { return `<div class="select-wrap"><select data-filter="asset" aria-label="Filter by endpoint">${assetOptions()}</select>${icon('down')}</div>`; }
function tableSearch(placeholder = 'Search software…') { return `<label class="table-search">${icon('search')}<input id="table-query" placeholder="${esc(placeholder)}" value="${esc(state.search)}" aria-label="${esc(placeholder)}"></label>`; }
function empty(title, text, symbol = 'search') { return `<div class="empty-state">${icon(symbol)}<h3>${esc(title)}</h3><p>${esc(text)}</p>${state.search || state.asset !== 'all' || state.status !== 'all' ? '<button class="button" data-action="clear">Clear filters</button>' : ''}</div>`; }
function info(text, warning = false) { return `<div class="info-banner ${warning ? 'warning' : ''}">${icon('info')}<span>${esc(text)}</span></div>`; }
function header(title, description) { return `<div class="page-header"><div><div class="eyebrow">ENDPOINT SECURITY, IN FOCUS</div><h1>${esc(title)}</h1><p>${esc(description)}</p></div><div class="header-actions"><button class="button" data-action="export">${icon('download')}Export report</button><button class="button primary" data-action="import">${icon('upload')}Import dataset</button></div></div><div class="context-bar"><span class="source-tag">${icon('layers')}${sourceIsReference() ? 'Reference dataset' : 'Imported dataset'}</span><span class="separator"></span><span class="context-date">${icon('calendar')}As of ${esc(displayDate(state.data.as_of))}</span><span class="separator"></span><span>${state.data.inputs.assets.length} endpoints in workspace</span><span class="live-label"><i class="status-dot"></i>Local matching engine</span></div>`; }
function baselineScore() {
  if (!sourceIsReference()) return null;
  const rows = scope(state.data.reference.compliance.assets);
  const passed = rows.reduce((sum, a) => sum + a.passed_weight, 0);
  const total = rows.reduce((sum, a) => sum + a.total_weight, 0);
  return {passed, total, percent: total ? passed / total * 100 : 0};
}
function referencePrograms() { return state.data.inputs.inventory.map((p,i) => ({...p, case_id:`P${String(i+1).padStart(2,'0')}`, reference: sourceIsReference() ? state.data.reference.decisions[i] : null})); }
function renderNav() {
  $('navigation').innerHTML = sections.map(([key,symbol,title]) => `<a class="nav-item ${state.page === key ? 'active' : ''}" href="#${key}" ${state.page === key ? 'aria-current="page"' : ''}>${icon(symbol)}<span>${title}</span>${key === 'endpoints' ? `<span class="nav-count">${state.data.inputs.assets.length}</span>` : key === 'vulnerabilities' ? `<span class="nav-count alert">${state.data.findings.length}</span>` : ''}</a>`).join('');
  $('breadcrumb-title').textContent = sections.find(s => s[0] === state.page)[2];
  document.title = `${sections.find(s => s[0] === state.page)[2]} · Endpoint Auditor`;
}
function stats() {
  const score = baselineScore();
  const findings = scope(state.data.findings);
  const active = findings.filter(f => f.exploitation === 'active').length;
  const programs = scope(referencePrograms());
  const allowed = programs.filter(p => p.reference?.decision === 'ALLOW').length;
  const proposals = scope(state.data.proposals);
  return `<div class="stats-grid">
    <article class="stat-card"><div class="stat-label">Baseline compliance ${icon('shield')}</div><div class="stat-value">${score ? score.percent.toFixed(1) : '—'}${score ? '<small>%</small>' : ''}</div><div class="stat-bottom">${score ? `<span class="small-pill">${score.passed} / ${score.total} checks</span>Reference score` : 'Baseline engine pending'}</div></article>
    <article class="stat-card"><div class="stat-label">Open vulnerabilities ${icon('bug')}</div><div class="stat-value">${findings.length}<small>findings</small></div><div class="stat-bottom"><span class="small-pill red">${active} actively exploited</span>Live matched</div></article>
    <article class="stat-card"><div class="stat-label">Applications inventoried ${icon('apps')}</div><div class="stat-value">${programs.length}<small>installs</small></div><div class="stat-bottom">${sourceIsReference() ? `<span class="small-pill">${allowed} allowed</span>${programs.length - allowed} denied · reference` : 'Policy engine pending'}</div></article>
    <article class="stat-card"><div class="stat-label">Patch-ready installs ${icon('calendar')}</div><div class="stat-value">${proposals.length}<small>updates</small></div><div class="stat-bottom"><span class="small-pill amber">${findings.filter(f => f.status === 'NO_FIX').length} no fix</span>Proposals, not scheduled</div></article>
  </div>`;
}
function assetChart() {
  if (!sourceIsReference()) return empty('Baseline evaluation is pending', 'Imported data is available for vulnerability matching.', 'shield');
  return `<div class="asset-chart">${scope(state.data.reference.compliance.assets).map(a => {
    const score = a.passed_weight / a.total_weight * 100;
    return `<div class="asset-bar-row"><span class="bar-label" title="${esc(assetById(a.asset_id).hostname)}">${esc(assetById(a.asset_id).hostname)}</span><svg class="bar-chart" viewBox="0 0 100 12" preserveAspectRatio="none" role="img" aria-label="${esc(assetById(a.asset_id).hostname)}: ${score.toFixed(1)} percent reference baseline"><rect width="100" height="12" rx="2" class="bar-bg"/><rect width="${score.toFixed(3)}" height="12" rx="2" class="bar-data ${score < 70 ? 'low' : score < 90 ? 'medium' : ''}"/></svg><span class="bar-number">${score.toFixed(0)}%</span></div>`;
  }).join('')}</div>`;
}
function attentionPanel() {
  const active = scope(state.data.findings).filter(f => f.exploitation === 'active');
  const nofix = scope(state.data.findings).filter(f => f.status === 'NO_FIX');
  const unknown = scope(state.data.unknown_versions);
  return `<section class="panel"><div class="panel-heading attention-heading"><h2>Needs attention <span class="tiny-count">${active.length + nofix.length + unknown.length} signals</span></h2>${icon('activity')}</div><div class="attention-list">
    <div class="attention-item" role="button" tabindex="0" data-action="active-findings"><span class="attention-icon">${icon('alert')}</span><div><div class="attention-title">Active exploitation detected</div><p>${active.length} findings need your first review.<br>Prioritize known exploitation.</p></div><span class="attention-tag">Critical</span></div>
    <div class="attention-item" role="button" tabindex="0" data-action="nofix-findings"><span class="attention-icon amber">${icon('lock')}</span><div><div class="attention-title">No patch available</div><p>${nofix.length} findings require an alternative.<br>Review exposure and controls.</p></div></div>
    <div class="attention-item" role="button" tabindex="0" data-action="unknown"><span class="attention-icon neutral">${icon('help')}</span><div><div class="attention-title">Version needs verification</div><p>${unknown.length} installed versions could not be parsed.<br>Unknown does not mean safe.</p></div></div>
    </div><div class="attention-footer"><span>Every finding includes match evidence</span><button class="text-button" data-nav="vulnerabilities">Review findings</button></div></section>`;
}
function segments(items) { return `<div class="segmented" aria-label="Filter findings">${items.map(([value,label,count]) => `<button class="segment ${state.status === value ? 'active' : ''}" data-status="${value}" aria-pressed="${state.status === value}">${label}${count === undefined ? '' : `<span class="segment-count">${count}</span>`}</button>`).join('')}</div>`; }
function pagination(total, size) {
  const pages = Math.max(1, Math.ceil(total/size));
  state.index = Math.min(state.index, pages);
  return `<div class="table-footer"><span>${total ? `Showing ${(state.index-1)*size+1}–${Math.min(state.index*size,total)} of ${total}` : 'No matching results'}</span><div class="pagination"><button class="page-button" data-paginate="${state.index-1}" aria-label="Previous page" ${state.index === 1 ? 'disabled' : ''}>‹</button>${Array.from({length:Math.min(pages,7)},(_,i) => `<button class="page-button ${state.index === i+1 ? 'active' : ''}" data-paginate="${i+1}" aria-label="Page ${i+1}" ${state.index === i+1 ? 'aria-current="page"' : ''}>${i+1}</button>`).join('')}<button class="page-button" data-paginate="${state.index+1}" aria-label="Next page" ${state.index === pages ? 'disabled' : ''}>›</button></div></div>`;
}
function findingTable(compact = false) {
  const all = scope(state.data.findings);
  let rows = searched(all).filter(f => state.status === 'all' || state.status === 'active' && f.exploitation === 'active' || state.status === 'nofix' && f.status === 'NO_FIX').sort(byRisk);
  const size = compact ? 5 : 10;
  const footer = pagination(rows.length,size);
  rows = rows.slice((state.index-1)*size,state.index*size);
  return `<section class="panel"><div class="table-toolbar">${segments([['all','All findings',all.length],['active','Exploited',all.filter(f => f.exploitation === 'active').length],['nofix','No fix',all.filter(f => f.status === 'NO_FIX').length]])}<div class="table-actions">${tableSearch()}${assetSelect()}</div></div>
    ${rows.length ? `<div class="table-scroll"><table><thead><tr><th>Software / advisory</th><th>Endpoint</th><th>Severity</th><th>Installed version</th><th>Remediation</th><th aria-label="Details"></th></tr></thead><tbody>${rows.map((f,i) => `<tr tabindex="0" data-detail="${esc(f.finding_id)}" data-type="finding" aria-label="Inspect ${esc(f.product)} on ${esc(f.asset_id)}"><td><div class="product-cell">${productLogo(f.product,i)}<span><span class="cell-title">${esc(friendly(f.product))}</span><span class="cell-sub">${esc(f.advisory_id)} ${f.exploitation === 'active' ? '· Actively exploited' : f.exploitation === 'poc' ? '· Public proof of concept' : ''}</span></span></div></td><td><span class="cell-title">${esc(assetById(f.asset_id)?.hostname || f.asset_id)}</span><span class="cell-sub">${esc(f.asset_id)} · ${esc(assetById(f.asset_id)?.os)}</span></td><td>${badge(`${friendly(severity(f))} · ${f.cvss.toFixed(1)}`,severity(f),true)}</td><td class="mono">${esc(f.installed)}</td><td>${f.fixed_in ? badge(`Update to ${f.fixed_in}`,'success') : badge('No fix available','high')}</td><td>${icon('chevron')}</td></tr>`).join('')}</tbody></table></div>` : empty('No findings match these filters','Try another endpoint or search term.')} ${footer}</section>`;
}
function overview() { return `${header('Fleet overview','A clear picture of your endpoints. A smarter path to compliance.')}${stats()}<div class="overview-grid"><section class="panel"><div class="panel-heading"><div><h2>Compliance across your fleet</h2><p>Reference baseline, by endpoint</p></div><button class="text-button" data-nav="baseline">View baseline</button></div><div class="chart-legend"><span><i class="legend-dot"></i>Passing checks</span><span><i class="legend-dot soft"></i>Remaining checks</span></div>${assetChart()}<div class="panel-note">${icon('info')}Hand-authored baseline expectations. Live evaluation is pending.</div></section>${attentionPanel()}</div><div class="section-heading"><div><h2>Prioritize what matters</h2><p>Vulnerabilities matched to the software actually installed.</p></div><button class="text-button" data-nav="vulnerabilities">All vulnerabilities</button></div>${findingTable(true)}<div class="bottom-banner"><div class="banner-content"><span class="banner-icon">${icon('calendar')}</span><div><h3>Turn findings into your next maintenance plan</h3><p>Review branch-aware patch targets, dependencies and reboot requirements.</p></div></div><button class="button" data-nav="patches">Explore patch proposals</button></div>`; }
function endpoints() {
  const rows = searched(scope(state.data.inputs.assets));
  return `${header('Your endpoints','Every asset, its exposure and the evidence behind it.')}<div class="filter-line"><h2>${rows.length} endpoints <span class="tab-count">${state.data.inputs.inventory.length} installs</span></h2><div class="table-actions">${tableSearch('Search endpoints…')}${assetSelect()}</div></div><div class="endpoint-grid">${rows.map((a,i) => {
    const programs = state.data.inputs.inventory.filter(p => p.asset_id === a.asset_id);
    const findings = state.data.findings.filter(f => f.asset_id === a.asset_id);
    const baseline = state.data.reference?.compliance.assets.find(b => b.asset_id === a.asset_id);
    return `<article class="endpoint-card" data-detail="${esc(a.asset_id)}" data-type="asset" role="button" tabindex="0" aria-label="Inspect ${esc(a.hostname)}"><div class="endpoint-card-header">${productLogo(a.os,i)}<div><span class="cell-title">${esc(a.hostname)}</span><span class="cell-sub">${esc(a.asset_id)} · ${esc(friendly(a.os))}</span></div>${badge(`Tier ${a.criticality}`,a.criticality === 3 ? 'high' : 'neutral')}</div><div class="endpoint-metrics"><span><strong>${programs.length}</strong>Applications</span><span><strong>${findings.length}</strong>Findings</span><span><strong>${baseline ? `${(baseline.passed_weight/baseline.total_weight*100).toFixed(0)}%` : '—'}</strong>Reference baseline</span></div></article>`;
  }).join('') || empty('No endpoints found','Try a different search.','monitor')}</div>`;
}
function applications() {
  let all = scope(referencePrograms());
  let rows = searched(all).filter(p => state.status === 'all' || p.reference?.decision.toLowerCase() === state.status);
  const footer = pagination(rows.length,10); rows = rows.slice((state.index-1)*10,state.index*10);
  return `${header('Application control','Follow every application back to its identity and policy outcome.')}${info(sourceIsReference() ? 'These are hand-authored policy expectations for the reference dataset. The policy engine is not implemented; these are not live enforcement decisions.' : 'Your inventory is loaded. Policy evaluation is pending; no application is marked safe or denied.')}<section class="panel"><div class="table-toolbar">${segments([['all','All applications',all.length],['allow','Allowed',all.filter(p=>p.reference?.decision === 'ALLOW').length],['deny','Denied',all.filter(p=>p.reference?.decision === 'DENY').length]])}<div class="table-actions">${tableSearch('Search applications…')}${assetSelect()}</div></div>${rows.length ? `<div class="table-scroll"><table><thead><tr><th>Application</th><th>Endpoint</th><th>Reference decision</th><th>Reason</th><th>Install location</th><th></th></tr></thead><tbody>${rows.map((p,i) => `<tr data-detail="${esc(p.case_id)}" data-type="program" tabindex="0"><td><div class="product-cell">${productLogo(p.name,i)}<span><span class="cell-title">${esc(friendly(p.name))}</span><span class="cell-sub">${esc(p.version)}</span></span></div></td><td>${esc(assetById(p.asset_id)?.hostname)}</td><td>${p.reference ? badge(p.reference.decision,p.reference.decision === 'ALLOW' ? 'success' : 'critical',true) : badge('Not evaluated')}</td><td class="mono">${esc(p.reference?.reason_code || 'Engine pending')}</td><td class="mono path-cell" title="${esc(p.path)}">${esc(p.path)}</td><td>${icon('chevron')}</td></tr>`).join('')}</tbody></table></div>` : empty('No applications found','Try another filter.')}${footer}</section>`;
}
function vulnerabilities() { return `${header('Vulnerabilities','Exact product matches. Branch-aware fixes. Evidence you can inspect.')}${stats()}${findingTable()}${state.data.unknown_versions.length ? `<div class="bottom-banner"><div class="banner-content"><span class="banner-icon">${icon('help')}</span><div><h3>${state.data.unknown_versions.length} version${state.data.unknown_versions.length === 1 ? '' : 's'} could not be verified</h3><p>These installs are reported separately, never treated as safe.</p></div></div><button class="button" data-action="unknown">Inspect unknown versions</button></div>` : ''}`; }
function patches() {
  const rows = searched(scope(state.data.proposals));
  return `${header('Patch planner','The right version, for the right branch, with a clear chain of evidence.')}${info('These are live patch proposals, not an optimized schedule. Capacity allocation, risk scoring and deadline enforcement are pending the scheduler phase.')}<div class="window-strip">${state.data.inputs.schedule.map(w => `<div class="window-tile"><h3>${esc(w.window_id)} ${badge('Not scheduled')}</h3><p>Day +${w.start_day} · ${w.capacity_min} minutes capacity</p></div>`).join('')}</div><div class="filter-line"><h2>Patch proposals <span class="tab-count">${rows.length}</span></h2><div class="table-actions">${tableSearch('Search proposals…')}${assetSelect()}</div></div><div class="card-grid">${rows.map((p,i) => `<article class="patch-card"><div class="patch-card-top"><div class="product-cell">${productLogo(p.product,i)}<div><span class="cell-title">${esc(friendly(p.product))}</span><span class="cell-sub">${esc(assetById(p.asset_id)?.hostname)}</span></div></div>${badge(`${p.advisories.length} ${p.advisories.length === 1 ? 'advisory' : 'advisories'}`,'success')}</div><div class="patch-version"><span>Target version</span><strong>${esc(p.target_version)}</strong></div><p>Resolves ${p.advisories.map(esc).join(', ')}</p><div class="patch-details"><span>${icon('clock')}${p.duration} min install</span><span>${icon(p.reboot_required ? 'refresh' : 'check')}${p.reboot_required ? 'Reboot required' : 'No reboot'}</span>${p.depends_on.length ? `<span>${icon('layers')}Requires ${p.depends_on.map(esc).join(', ')}</span>` : ''}</div><button class="text-button patch-evidence" data-detail="${esc(p.action_id)}" data-type="proposal">Inspect patch evidence ${icon('external')}</button></article>`).join('') || empty('No patch proposals found','Some findings have no available fix. Review the vulnerability evidence.','calendar')}</div>`;
}
function baseline() {
  const score = baselineScore();
  return `${header('Baseline audit','Understand your foundation, one configuration check at a time.')}${info('Baseline scores below are authored reference expectations, not live checklist evaluations. Non-applicable OS checks are excluded from the reference denominator.')}<section class="panel baseline-summary"><div><div class="eyebrow">REFERENCE BASELINE</div><div class="big-score">${score ? score.percent.toFixed(1) : '—'}${score ? '<small>%</small>' : ''}</div><p>${score ? `${score.passed} of ${score.total} applicable checks passed across the selected endpoints.` : 'No reference scores for an imported dataset.'}</p></div><div><div class="panel-heading"><h2>Endpoint breakdown</h2>${assetSelect()}</div>${assetChart()}</div></section><div class="section-heading"><div><h2>The 15-point security baseline</h2><p>Checklist definitions and applicability. Live scoring is pending.</p></div></div><section class="panel"><div class="table-scroll"><table><thead><tr><th>Configuration check</th><th>Applies to</th><th>Predicate</th><th>Weight</th></tr></thead><tbody>${state.data.inputs.checklist.map(c => `<tr><td><div class="product-cell"><span class="checkbox-icon">${icon('checklist')}</span><span><span class="cell-title">${esc(c.title)}</span><span class="cell-sub">${esc(c.id)}</span></span></div></td><td>${badge(c.applies_to.length ? c.applies_to.map(friendly).join(', ') : 'All platforms')}</td><td class="mono">${esc(c.predicate.key)} ${esc(c.predicate.op)} ${esc(JSON.stringify(c.predicate.value))}</td><td>${c.weight}</td></tr>`).join('')}</tbody></table></div></section>`;
}
function reports() { return `${header('Audit reports','Share the facts, preserve the evidence and make the limits clear.')}<div class="card-grid"><section class="panel report-preview"><div class="eyebrow">CURRENT WORKSPACE</div><h2>Endpoint matching report</h2><p class="reference-note">As of ${esc(displayDate(state.data.as_of))} · ${sourceIsReference() ? 'Reference fixture' : 'Imported inventory'}</p><h3>Included in your export</h3><ul><li>${state.data.inputs.inventory.length} program inputs across ${state.data.inputs.assets.length} endpoints</li><li>${state.data.findings.length} matched vulnerability findings with range evidence</li><li>${state.data.proposals.length} branch-aware patch proposals</li><li>${state.data.unknown_versions.length} unknown-version findings</li><li>Explicit input errors and implementation limits</li></ul><p class="reference-note">Reference policy decisions and baseline expectations are separate from live matching results. No optimized scheduling or overall compliance claim is made.</p><div class="action-row"><button class="button primary" data-action="download-json">${icon('download')}Download JSON</button><button class="button" data-action="download-csv">${icon('file')}Findings CSV</button></div></section><section class="panel report-preview"><div class="eyebrow">METHOD &amp; ASSUMPTIONS</div><h2>Confidence comes from transparency.</h2><ul><li>Product matching uses exact canonical keys and explicit aliases.</li><li>Affected ranges use inclusive introduced and exclusive fixed boundaries.</li><li>Signer names are inventory assertions; signatures are not cryptographically verified.</li><li>Filesystem paths are strings. The tool never opens an audited binary.</li><li>Phase 2's required Hypothesis validation is still pending.</li></ul><button class="button" data-action="engine">${icon('activity')}View engine status</button></section></div>`; }
function render() {
  if (!state.data) return;
  const active = document.activeElement;
  const focusId = active?.id;
  const position = active instanceof HTMLInputElement ? active.selectionStart : null;
  renderNav();
  const inputWarning = state.data.input_errors.length ? `<div class="info-banner warning">${icon('alert')}<span>${state.data.input_errors.length} input errors require review. Findings may be incomplete.</span><button class="text-button" data-action="input-errors">Inspect errors</button></div>` : '';
  $('app').innerHTML = inputWarning + ({overview,endpoints,applications,vulnerabilities,patches,baseline,reports})[state.page]();
  $('footer-source').textContent = `${sourceIsReference() ? 'Reference fixture' : 'Imported dataset'} · ${state.data.as_of}`;
  if (focusId && $(focusId)) { $(focusId).focus({preventScroll:true}); if (position !== null && $(focusId) instanceof HTMLInputElement) $(focusId).setSelectionRange(position,position); }
}
function navigate(page, status = 'all') {
  state.page = sections.some(s => s[0] === page) ? page : 'overview';
  state.search = ''; state.status = status; state.index = 1; $('global-search').value = '';
  if (location.hash !== `#${state.page}`) history.replaceState(null,'',`#${state.page}`);
  $('sidebar').classList.remove('open'); document.querySelector('[data-action="menu"]').setAttribute('aria-expanded','false'); render(); window.scrollTo({top:0,behavior:'instant'});
}
function showModal(title, body, footer = '') {
  $('modal').innerHTML = `<div class="dialog-header"><h2 id="modal-title">${esc(title)}</h2><button class="icon-button" data-close="modal" aria-label="Close dialog">${icon('close')}</button></div><div class="dialog-body">${body}</div>${footer ? `<div class="dialog-footer">${footer}</div>` : ''}`;
  $('modal').showModal();
}
function detailPair(label,value) { return `<div class="detail-pair"><span>${esc(label)}</span><span>${esc(value)}</span></div>`; }
function inspect(type,id) {
  let title,content;
  if (type === 'finding') {
    const f = state.data.findings.find(row => row.finding_id === id); if (!f) return;
    title = friendly(f.product);
    content = `<div class="action-row">${badge(`${friendly(severity(f))} · CVSS ${f.cvss}`,severity(f))}${badge(f.exploitation === 'active' ? 'Actively exploited' : f.exploitation === 'poc' ? 'Public PoC' : 'No known exploitation', f.exploitation === 'active' ? 'critical' : 'neutral')}</div><h3>Vulnerability finding</h3>${detailPair('Finding ID',f.finding_id)}${detailPair('Advisory',f.advisory_id)}${detailPair('Endpoint',assetById(f.asset_id)?.hostname)}${detailPair('Installed',f.installed)}${detailPair('Fixed in branch',f.fixed_in || 'No fix available')}${detailPair('Install path',f.install_path)}<h3>Matched affected range</h3><pre class="evidence-box">${esc(JSON.stringify(f.matched_range,null,2))}</pre><h3>Match evidence</h3><pre class="evidence-box">${esc(f.evidence)}</pre><p class="reference-note">Product, installed version and containing range come from the live matching engine. A patch proposal is not an optimized schedule.</p>`;
  } else if (type === 'program') {
    const p = referencePrograms().find(row => row.case_id === id); if (!p) return;
    title = friendly(p.name);
    content = `${p.reference ? badge(`${p.reference.decision} · Reference`,p.reference.decision === 'ALLOW' ? 'success' : 'critical') : badge('Not evaluated')}${detailPair('Endpoint',assetById(p.asset_id)?.hostname)}${detailPair('Version',p.version)}${detailPair('Signer assertion',p.signer || 'Unsigned')}${detailPair('Signature assertion',p.sig_valid ? 'Valid (asserted)' : 'Invalid / absent')}${detailPair('Path',p.path)}<h3>SHA-256</h3><pre class="evidence-box">${esc(p.sha256)}</pre>${p.reference ? `<h3>Hand-authored policy expectation</h3><pre class="evidence-box">${esc(JSON.stringify(p.reference,null,2))}</pre>` : ''}<p class="reference-note">Reference decisions are fixture expectations. The policy engine and cryptographic signature verification are not implemented.</p>`;
  } else if (type === 'asset') {
    const a = assetById(id); if (!a) return; title = a.hostname;
    content = `${badge(friendly(a.os))}${detailPair('Asset ID',a.asset_id)}${detailPair('Criticality',`${a.criticality} / 3`)}${detailPair('Eligible windows',a.window_ids.join(', ') || 'No eligible window')}${detailPair('Reboot duration',`${a.reboot_min} minutes`)}<h3>Configuration facts</h3><pre class="evidence-box">${esc(JSON.stringify(a.config,null,2))}</pre><p class="reference-note">Configuration values are supplied inventory facts. Baseline evaluation is pending.</p>`;
  } else {
    const p = state.data.proposals.find(row => row.action_id === id); if (!p) return; title = `Patch ${friendly(p.product)}`;
    content = `${badge('Patch proposal','success')}${detailPair('Action ID',p.action_id)}${detailPair('Endpoint',assetById(p.asset_id)?.hostname)}${detailPair('Target version',p.target_version)}${detailPair('Resolved advisories',p.advisories.join(', '))}${detailPair('Patch duration',`${p.duration} minutes`)}${detailPair('Reboot',p.reboot_required ? 'Required; extra asset cost' : 'Not required')}${detailPair('Dependencies',p.depends_on.join(', ') || 'None')}<h3>Proposal evidence</h3><pre class="evidence-box">${esc(p.evidence)}</pre><p class="reference-note">This proposal has not been allocated to a maintenance window. Risk optimization is pending.</p>`;
  }
  $('drawer').innerHTML = `<div class="dialog-header"><div><div class="eyebrow">EVIDENCE INSPECTOR</div><h2 id="drawer-title">${esc(title)}</h2></div><button class="icon-button" data-close="drawer" aria-label="Close evidence inspector">${icon('close')}</button></div><div class="dialog-body">${content}</div>`;
  $('drawer').showModal();
}
function engineModal() { showModal('Engine & validation status',`<p>A transparent view of what is implemented and what is validated.</p>${[
  ['Schemas & independent fixtures','22 tests passed · committed','check',false],
  ['Versions & vulnerability matching','19 deterministic tests passed; Hypothesis gate pending','activity',true],
  ['Application-control engine','Reference expectations shown; not implemented','lock',true],
  ['Risk-optimal scheduler','Branch-aware patch proposals available; optimization pending','calendar',true],
  ['Baseline evaluation & full audit','Reference baseline scores shown; live scoring pending','checklist',true],
].map(([t,s,i,pending])=>`<div class="engine-step ${pending?'pending':''}"><span class="engine-step-icon">${icon(i)}</span><div><strong>${t}</strong><small>${s}</small></div></div>`).join('')}<p class="reference-note">Required validation dependencies were unavailable in the build sandbox. This UI does not mark blocked gates as passed.</p>`); }
function importModal() {
  state.imported = null;
  showModal('Bring your inventory into focus',`<p>Import a complete dataset bundle, or select the six input JSON files together. Everything stays on this machine.</p><label class="file-zone" id="file-zone" tabindex="0" role="button">${icon('upload')}<strong>Choose JSON files or drop them here</strong><small>inventory · assets · approved · advisories · checklist · schedule</small><small>50 MB total limit · controls.json is optional</small><input id="file-input" type="file" accept=".json,application/json" multiple></label><div id="import-feedback"></div><p class="reference-note">Import evaluates vulnerability matches and patch targets. Policy and baseline results remain unevaluated for imported data.</p><button class="text-button" data-action="sample">Download the current input bundle ${icon('download')}</button>`,`<button class="button" data-close="modal">Cancel</button><button class="button primary" id="import-run" data-action="run-import" disabled>${icon('activity')}Validate &amp; match</button>`);
  $('file-input').addEventListener('change', event => acceptFiles(event.target.files));
  const zone = $('file-zone');
  zone.addEventListener('keydown',e => { if (e.key === 'Enter' || e.key === ' ') {e.preventDefault();$('file-input').click();} });
  zone.addEventListener('dragover',e => {e.preventDefault();zone.classList.add('dragover');});
  zone.addEventListener('dragleave',() => zone.classList.remove('dragover'));
  zone.addEventListener('drop',e => {e.preventDefault();zone.classList.remove('dragover');acceptFiles(e.dataTransfer.files);});
}
async function acceptFiles(fileList) {
  try {
    const files = Array.from(fileList); if (!files.length) return;
    if (files.reduce((n,f)=>n+f.size,0) > 50*1024*1024) throw new Error('The selected files exceed the 50 MB total limit.');
    const parsed = await Promise.all(files.map(async f => [f.name,JSON.parse(await f.text())]));
    let bundle;
    if (parsed.length === 1 && parsed[0][1].inventory) bundle = parsed[0][1];
    else {
      bundle = {};
      for (const [name,value] of parsed) {
        const key = name.replace(/\.json$/i,'');
        if (!['inventory','assets','approved','advisories','checklist','schedule','controls'].includes(key)) throw new Error(`Unrecognized input file: ${name}`);
        if (Object.hasOwn(bundle,key)) throw new Error(`Duplicate input file: ${name}`);
        bundle[key] = value;
      }
    }
    for (const key of ['inventory','assets','approved','advisories','checklist','schedule']) if (!Object.hasOwn(bundle,key)) throw new Error(`Missing required input: ${key}`);
    state.imported = bundle;
    $('import-feedback').innerHTML = `<div class="file-summary">${esc(files.map(f=>f.name).join(', '))}<br>Ready for strict server-side validation. No rows will be silently discarded.</div>`;
    $('import-run').disabled = false;
  } catch (error) {
    state.imported = null; $('import-run').disabled = true;
    $('import-feedback').innerHTML = `<div class="error-list">${esc(error.message)}</div>`;
  }
}
async function runImport() {
  if (!state.imported) return;
  $('import-run').disabled = true; $('import-run').textContent = 'Validating & matching…';
  try {
    const response = await fetch('/api/match',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(state.imported)});
    const data = await response.json();
    if (!response.ok) throw new Error(data.input_errors.map(e => `${(e.loc || []).join('.')}: ${e.msg || e.message || e.evidence}`).join('\n'));
    state.data = data; state.asset = 'all'; $('modal').close(); navigate('overview'); toast('Dataset validated. Matching results are ready.');
  } catch (error) {
    $('import-feedback').innerHTML = `<div class="error-list">${esc(error.message)}</div>`;
    $('import-run').disabled = false; $('import-run').textContent = 'Validate & match';
  }
}
function download(name,text,type) {
  const url = URL.createObjectURL(new Blob([text],{type})); const a = document.createElement('a');
  a.href = url; a.download = name; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000); toast(`${name} downloaded`);
}
function jsonDownload() { download(`endpoint-report-${state.data.as_of}.json`,JSON.stringify(state.data,null,2)+'\n','application/json'); }
function csvDownload() {
  const keys = ['finding_id','asset_id','advisory_id','product','installed','fixed_in','cvss','exploitation','status','install_path'];
  const cell = value => { let s = String(value ?? ''); if (/^[\s]*[=+\-@]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g,'""')}"`; };
  download(`endpoint-findings-${state.data.as_of}.csv`,[keys.map(cell).join(','),...state.data.findings.map(f=>keys.map(k=>cell(f[k])).join(','))].join('\r\n')+'\r\n','text/csv;charset=utf-8');
}
const actions = {
  menu: () => { const open=$('sidebar').classList.toggle('open'); document.querySelector('[data-action="menu"]').setAttribute('aria-expanded',String(open)); },
  engine: engineModal,
  'input-errors': () => showModal('Input errors',`<p>These feed errors are retained in the workspace export. Fix them and import the dataset again.</p><pre class="error-list">${esc(JSON.stringify(state.data.input_errors,null,2))}</pre>`),
  import: importModal,
  'run-import': runImport,
  export: () => showModal('Export your audit evidence',`<p>Choose a format. Exports describe the current workspace and retain its implementation limits.</p><button class="report-option" data-action="download-json">${icon('code')}<span><strong>Complete workspace · JSON</strong><small>Inputs, live findings, patch proposals, evidence and capability status.</small></span></button><button class="report-option" data-action="download-csv">${icon('file')}<span><strong>Vulnerability findings · CSV</strong><small>A spreadsheet-ready list of proven vulnerability matches.</small></span></button><button class="report-option" data-action="print">${icon('monitor')}<span><strong>Current view · Print or PDF</strong><small>Print the current filtered workspace using your browser.</small></span></button>`),
  'download-json': jsonDownload,
  'download-csv': csvDownload,
  sample: () => download('endpoint-dataset.json',JSON.stringify(state.data.inputs,null,2)+'\n','application/json'),
  print: () => { $('modal').close(); window.print(); },
  clear: () => {state.asset='all';state.search='';state.status='all';state.index=1;$('global-search').value='';render();},
  'active-findings': () => navigate('vulnerabilities','active'),
  'nofix-findings': () => navigate('vulnerabilities','nofix'),
  unknown: () => showModal('Versions that need verification',`<p>These versions could not be parsed. They are neither proven vulnerable nor assumed safe.</p>${state.data.unknown_versions.length ? state.data.unknown_versions.map(f=>`<h3>${esc(f.advisory_id)} · ${esc(assetById(f.asset_id)?.hostname)}</h3>${detailPair('Installed version',f.installed)}${detailPair('Finding ID',f.finding_id)}<pre class="evidence-box">${esc(f.evidence)}</pre>`).join('') : '<p>No unknown versions in this dataset.</p>'}`),
  help: () => showModal('Your evidence-first workspace',`<p>Start with the reference dataset or import your own inventory. Use the sidebar to move from fleet exposure to individual evidence.</p><ol class="method-list"><li><strong>Review vulnerabilities.</strong> Select any finding to inspect the affected range, installed version and branch fix.</li><li><strong>Inspect endpoints.</strong> Review software counts, maintenance eligibility and configuration facts.</li><li><strong>Review patch proposals.</strong> Targets are branch-aware and advisories on the same install are deduplicated.</li><li><strong>Export the evidence.</strong> Download the full workspace as JSON or findings as CSV.</li></ol><p class="reference-note">Policy and baseline figures are explicitly marked as reference expectations. Scheduling optimization and live policy evaluation are pending. No audited path is opened and no data is sent to an external service.</p>`,`<button class="button primary" data-close="modal">Got it</button>`),
};
document.addEventListener('click',event => {
  const target = event.target.closest('[data-action],[data-nav],[data-close],[data-detail],[data-status],[data-paginate]');
  if (!target) return;
  if (target.dataset.close) $(target.dataset.close).close();
  else if (target.dataset.nav) navigate(target.dataset.nav);
  else if (target.dataset.action) actions[target.dataset.action]?.();
  else if (target.dataset.detail) inspect(target.dataset.type,target.dataset.detail);
  else if (target.dataset.status) { state.status=target.dataset.status;state.index=1;render(); }
  else if (target.dataset.paginate) { state.index=Number(target.dataset.paginate);render(); }
});
document.addEventListener('input',event => {
  if (['global-search','table-query'].includes(event.target.id)) {
    state.search=event.target.value;state.index=1;
    if (event.target.id === 'table-query') $('global-search').value=state.search;
    render();
  }
});
document.addEventListener('change',event => { if (event.target.dataset.filter === 'asset') {state.asset=event.target.value;state.index=1;render();} });
document.addEventListener('keydown',event => {
  if (event.key === 'Escape') { $('sidebar').classList.remove('open'); document.querySelector('[data-action="menu"]').setAttribute('aria-expanded','false'); }
  if (event.key === '/' && !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName) && !$('modal').open && !$('drawer').open) {event.preventDefault();$('global-search').focus();}
  if ((event.key === 'Enter' || event.key === ' ') && event.target.matches('[data-detail]:not(button),[role="button"][data-action]')) {event.preventDefault();event.target.click();}
});
for (const id of ['modal','drawer']) $(id).addEventListener('click',e => { if (e.target === $(id)) {const r=$(id).getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom) $(id).close();} });
window.addEventListener('hashchange',()=>navigate(location.hash.slice(1)));
hydrateIcons();
fetch('/api/data').then(async response => {if(!response.ok) throw new Error('Local data could not be loaded.');return response.json();}).then(data=>{state.data=data;navigate(location.hash.slice(1)||'overview');}).catch(error=>{ $('app').innerHTML=`<div class="empty-state">${icon('alert')}<h3>Workspace connection unavailable</h3><p>${esc(error.message)}</p><p>Start the local UI server, then reload this page.</p><button class="button primary" data-action="reload">Reload workspace</button></div>`;actions.reload=()=>location.reload(); });
