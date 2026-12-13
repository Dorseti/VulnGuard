const state = {
  token: sessionStorage.getItem('vulnguard.token'),
  user: null,
  view: 'dashboard',
  filters: {
    assetSearch: '',
    assetEnvironment: '',
    vulnerabilityRisk: '',
    vulnerabilityStatus: '',
    cveSearch: '',
  },
  assets: [],
  cves: [],
  vulnerabilities: [],
};

const titles = {
  dashboard: 'Обзор',
  assets: 'Активы',
  vulnerabilities: 'Уязвимости',
  scans: 'Сканирования',
  cves: 'База CVE',
  remediation: 'Исправления',
  reports: 'Отчёты',
};

const severityNames = {
  NONE: 'Нет',
  LOW: 'Низкий',
  MEDIUM: 'Средний',
  HIGH: 'Высокий',
  CRITICAL: 'Критичный',
};

const statusNames = {
  OPEN: 'Открыта',
  IN_PROGRESS: 'В работе',
  FIXED: 'Исправлена',
  ACCEPTED_RISK: 'Риск принят',
  FALSE_POSITIVE: 'Ложное срабатывание',
  PENDING: 'Ожидает запуска',
  RUNNING: 'Выполняется',
  COMPLETED: 'Завершено',
  FAILED: 'Ошибка',
  TODO: 'К выполнению',
  DONE: 'Готово',
  CANCELLED: 'Отменено',
};

const typeNames = {
  SERVER: 'Сервер',
  APPLICATION: 'Приложение',
  DATABASE: 'База данных',
  NETWORK_DEVICE: 'Сетевое устройство',
  WORKSTATION: 'Рабочая станция',
  NETWORK: 'Сеть',
  WEB: 'Веб-приложение',
  AUTHENTICATED: 'С авторизацией',
  PRODUCTION: 'Продакшен',
  STAGING: 'Тестовая среда',
  DEV: 'Разработка',
  SUMMARY: 'Сводка',
  BY_ASSET: 'По активам',
  BY_SEVERITY: 'По уровню риска',
  REMEDIATION: 'Исправления',
};

const icons = {
  shield: '<path d="M12 3 21 6v6c0 5.7-3.8 9.1-9 11-5.2-1.9-9-5.3-9-11V6l9-3Z"/><path d="m8.5 12 2.2 2.2 4.8-5"/>',
  alert: '<path d="M12 3 22 20H2L12 3Z"/><path d="M12 9v5m0 3h.01"/>',
  server: '<rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 6.5h.01M8 17.5h.01M12 6.5h5m-5 11h5"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  scan: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  search: '<circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 4.5 4.5"/>',
  arrow: '<path d="M5 12h14m-6-6 6 6-6 6"/>',
  plus: '<path d="M12 5v14m-7-7h14"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L8 18l-4 1 1-4Z"/>',
  trash: '<path d="M3 6h18m-2 0-1 14H6L5 6m3 0V4h8v2m-6 4v6m4-6v6"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 6l2 2M4 16l2 2a7 7 0 0 0 12.5-3"/>',
  file: '<path d="M5 3h10l4 4v14H5z"/><path d="M14 3v5h5M8 12h8m-8 4h8"/>',
  box: '<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 8 9 5 9-5m-18 0v9l9 5 9-5V8m-9 5v9"/>',
};

function icon(name, className = '') {
  return `<svg class="${className}" viewBox="0 0 24 24" aria-hidden="true">${icons[name] ?? icons.box}</svg>`;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

function formatDate(value, includeTime = false) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('ru-RU', includeTime
    ? { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }
    : { day: '2-digit', month: 'short', year: 'numeric' }).format(date);
}

function statusPill(status) {
  const key = String(status ?? '').toLowerCase();
  return `<span class="status-pill status-${escapeHtml(key)}">${escapeHtml(statusNames[status] ?? status ?? '—')}</span>`;
}

function riskPill(level) {
  const key = String(level ?? '').toLowerCase();
  return `<span class="risk-pill risk-${escapeHtml(key)}">${escapeHtml(severityNames[level] ?? level ?? '—')}</span>`;
}

function toast(message, isError = false) {
  const region = document.getElementById('toast-region');
  const element = document.createElement('div');
  element.className = `toast${isError ? ' toast-error' : ''}`;
  element.innerHTML = `<span class="toast-icon">${icon(isError ? 'alert' : 'check')}</span><span class="toast-copy"><strong>${isError ? 'Не удалось выполнить действие' : 'Готово'}</strong><span>${escapeHtml(message)}</span></span>`;
  region.append(element);
  window.setTimeout(() => element.remove(), 4400);
}

async function api(path, options = {}) {
  const { publicRequest, ...fetchOptions } = options;
  const headers = new Headers(options.headers ?? {});
  if (state.token && publicRequest !== true) {
    headers.set('Authorization', `Bearer ${state.token}`);
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(`/api${path}`, { ...fetchOptions, headers });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = payload?.error?.code === 'RATE_LIMITED'
      ? 'Слишком много запросов. Подождите немного и повторите попытку.'
      : payload?.error?.message ?? `Ошибка HTTP ${response.status}`;
    const error = new Error(message);
    error.status = response.status;
    error.code = payload?.error?.code;
    throw error;
  }
  return payload;
}

function showLogin(message = '') {
  document.getElementById('app-shell').classList.add('is-hidden');
  document.getElementById('login-screen').classList.remove('is-hidden');
  document.getElementById('login-error').textContent = message;
}

function showApp() {
  document.getElementById('login-screen').classList.add('is-hidden');
  document.getElementById('app-shell').classList.remove('is-hidden');
  const user = state.user ?? {};
  const fullName = user.fullName || user.email || 'Пользователь';
  document.getElementById('user-name').textContent = fullName;
  document.getElementById('user-role').textContent = user.role || 'USER';
  document.getElementById('user-avatar').textContent = fullName.trim().charAt(0).toUpperCase();
  document.getElementById('topbar-date').textContent = new Intl.DateTimeFormat('ru-RU', {
    weekday: 'short', day: 'numeric', month: 'long',
  }).format(new Date());
}

function logOut() {
  state.token = null;
  state.user = null;
  sessionStorage.removeItem('vulnguard.token');
  showLogin();
  document.getElementById('login-password').value = '';
}

function setPageHeading(title, description, action = '') {
  document.getElementById('breadcrumb-title').textContent = title;
  return `<div class="page-heading"><div><div class="eyebrow-line">VulnGuard · Центр безопасности</div><h1>${escapeHtml(title)}</h1><p>${escapeHtml(description)}</p></div>${action ? `<div class="heading-actions">${action}</div>` : ''}</div>`;
}

function actionButton(label, action, iconName = 'plus', className = 'button-primary') {
  return `<button class="button ${className}" type="button" data-action="${escapeHtml(action)}">${icon(iconName)}${escapeHtml(label)}</button>`;
}

function metricCard(label, value, note, iconName, isAlert = false) {
  return `<article class="metric-card"><div class="metric-top"><span class="metric-label">${escapeHtml(label)}</span><span class="metric-icon${isAlert ? ' is-alert' : ''}">${icon(iconName)}</span></div><div class="metric-number">${escapeHtml(value)}</div><div class="metric-note">${note}</div></article>`;
}

function severityChart(rows) {
  const ordered = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'];
  const lookup = new Map((rows ?? []).map((row) => [row.severity, Number(row.vulnerabilities) || 0]));
  const max = Math.max(1, ...ordered.map((severity) => lookup.get(severity) ?? 0));
  const total = ordered.reduce((sum, severity) => sum + (lookup.get(severity) ?? 0), 0);
  const classes = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', NONE: 'none' };
  return `<div class="severity-list">${ordered.map((severity) => {
    const count = lookup.get(severity) ?? 0;
    const width = Math.round((count / max) * 200);
    const key = classes[severity];
    return `<div class="severity-row"><span class="severity-name"><i class="severity-dot severity-dot-${key}"></i>${escapeHtml(severityNames[severity])}</span><svg class="severity-bar" viewBox="0 0 200 8" preserveAspectRatio="none" role="img" aria-label="${escapeHtml(severityNames[severity])}: ${count}"><rect class="bar-track" x="0" y="0" width="200" height="8" rx="4"/><rect class="bar-${key}" x="0" y="0" width="${width}" height="8" rx="4"/></svg><strong class="severity-count">${count}</strong></div>`;
  }).join('')}</div><div class="severity-total"><span>Всего активных находок</span><strong>${total}</strong></div>`;
}

function renderCveRows(rows) {
  if (!rows?.length) return '<tr><td class="table-empty" colspan="3">Пока нет активных CVE в статистике</td></tr>';
  return rows.map(({ cve, affectedAssets }) => `<tr><td><span class="cve-code">${escapeHtml(cve?.cveId)}</span></td><td><span class="table-primary">${escapeHtml(cve?.title)}</span><span class="table-secondary">CVSS ${escapeHtml(cve?.cvssScore)}</span></td><td class="text-right"><strong>${Number(affectedAssets) || 0}</strong></td></tr>`).join('');
}

function renderMostVulnerable(rows) {
  if (!rows?.length) return '<tr><td class="table-empty" colspan="3">Активных находок пока нет</td></tr>';
  return rows.map(({ asset, vulnerabilities }) => `<tr><td><div class="table-name-cell"><span class="asset-avatar">${icon('server')}</span><span><span class="table-primary">${escapeHtml(asset?.name)}</span><span class="table-secondary">${escapeHtml(typeNames[asset?.type] ?? asset?.type)}</span></span></div></td><td>${Number(vulnerabilities) || 0}</td><td class="text-right">${Number(asset?.criticality) || 0}<span class="muted"> / 5</span></td></tr>`).join('');
}

function renderScanRows(rows) {
  if (!rows?.length) return '<div class="empty-state"><div><strong>Сканирований пока нет</strong><p>Запустите первое сканирование, чтобы добавить результаты в систему.</p></div></div>';
  return `<div class="scan-list">${rows.map((scan) => `<div class="scan-row"><span class="scan-type-icon">${icon('scan')}</span><span class="scan-row-main"><strong>${escapeHtml(scan.name)}</strong><small>${escapeHtml(typeNames[scan.type] ?? scan.type)} · ${formatDate(scan.createdAt, true)}</small></span>${statusPill(scan.status)}</div>`).join('')}</div>`;
}

async function renderDashboard() {
  const page = document.getElementById('page-content');
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем обзор безопасности…</div>';
  const [summaryResult, severityResult, assetsResult, cvesResult, scansResult] = await Promise.all([
    api('/dashboard/summary'),
    api('/dashboard/by-severity'),
    api('/dashboard/most-vulnerable-assets?limit=5'),
    api('/dashboard/top-cves?limit=5'),
    api('/scans?limit=4&sortBy=createdAt&order=desc'),
  ]);
  const summary = summaryResult.data ?? {};
  const severity = severityResult.data ?? [];
  const assets = assetsResult.data ?? [];
  const cves = cvesResult.data ?? [];
  const scans = scansResult.data ?? [];
  const totalFindings = severity.reduce((sum, row) => sum + (Number(row.vulnerabilities) || 0), 0);
  document.getElementById('nav-asset-count').textContent = summary.assets ?? '0';
  document.getElementById('nav-vuln-count').textContent = summary.openVulnerabilities ?? '0';
  page.innerHTML = `
    <section class="dashboard-welcome"><div class="welcome-content"><p class="eyebrow">${new Intl.DateTimeFormat('ru-RU', { weekday: 'long', day: 'numeric', month: 'long' }).format(new Date())}</p><h1>Ваша инфраструктура под контролем.</h1><p>Главное о рисках и защите — в одном обзоре.</p></div><span class="welcome-mark">${icon('shield')}</span></section>
    <section class="metrics-grid" aria-label="Ключевые показатели">
      ${metricCard('Активные уязвимости', summary.openVulnerabilities ?? 0, `<strong>${totalFindings} всего</strong> с учётом текущих статусов`, 'alert', true)}
      ${metricCard('Критичные с эксплойтом', summary.criticalWithExploits ?? 0, 'Требуют первоочередного внимания', 'shield', true)}
      ${metricCard('Активы под наблюдением', summary.assets ?? 0, 'Все зарегистрированные активы', 'server')}
      ${metricCard('Исправлено за 30 дней', summary.fixedLast30Days ?? 0, `<strong>${summary.fixedLast7Days ?? 0}</strong> за последнюю неделю`, 'check')}
    </section>
    <section class="dashboard-grid">
      <div class="dashboard-column">
        <article class="panel"><div class="panel-header"><div><h2 class="panel-title">${icon('alert')}Распределение по уровню риска</h2><p class="panel-subtitle">Текущие активные находки</p></div><button class="panel-link" type="button" data-view="vulnerabilities">Все находки ${icon('arrow')}</button></div><div class="panel-body">${severityChart(severity)}<div class="risk-callout"><span class="risk-callout-icon">${icon('alert')}</span><span class="risk-callout-text"><strong>Критичные уязвимости с эксплойтом</strong><br/>Могут быть использованы для атаки на систему.</span><strong class="risk-callout-number">${Number(summary.criticalWithExploits) || 0}</strong></div></div></article>
        <article class="panel"><div class="panel-header"><div><h2 class="panel-title">${icon('server')}Самые уязвимые активы</h2><p class="panel-subtitle">По числу открытых находок</p></div><button class="panel-link" type="button" data-view="assets">Все активы ${icon('arrow')}</button></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Актив</th><th>Находки</th><th class="text-right">Важность</th></tr></thead><tbody>${renderMostVulnerable(assets)}</tbody></table></div></article>
      </div>
      <div class="dashboard-column">
        <article class="panel"><div class="panel-header"><div><h2 class="panel-title">${icon('alert')}Распространённые CVE</h2><p class="panel-subtitle">Чаще всего встречаются в инфраструктуре</p></div><button class="panel-link" type="button" data-view="cves">Каталог CVE ${icon('arrow')}</button></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>CVE</th><th>Уязвимость</th><th class="text-right">Активы</th></tr></thead><tbody>${renderCveRows(cves)}</tbody></table></div></article>
        <article class="panel"><div class="panel-header"><div><h2 class="panel-title">${icon('scan')}Последние сканирования</h2><p class="panel-subtitle">История проверок инфраструктуры</p></div><button class="panel-link" type="button" data-view="scans">Все сканирования ${icon('arrow')}</button></div><div class="panel-body">${renderScanRows(scans)}</div></article>
      </div>
    </section>`;
}

function toolbar({ search = '', searchPlaceholder = 'Поиск…', filters = '', action = '', showSearch = true } = {}) {
  const searchField = showSearch ? `<label class="search-field">${icon('search')}<input type="search" data-filter="search" value="${escapeHtml(search)}" placeholder="${escapeHtml(searchPlaceholder)}" /></label>` : '';
  return `<div class="toolbar">${searchField}${filters}<span class="toolbar-spacer"></span>${action}</div>`;
}

function emptyRow(columns, title, message) {
  return `<tr><td class="table-empty" colspan="${columns}"><strong>${escapeHtml(title)}</strong><br/>${escapeHtml(message)}</td></tr>`;
}

function assetRows(assets) {
  if (!assets.length) return emptyRow(6, 'Активы не найдены', 'Добавьте актив или измените параметры поиска.');
  return assets.map((asset) => `<tr><td><div class="table-name-cell"><span class="asset-avatar">${icon('server')}</span><span><span class="table-primary">${escapeHtml(asset.name)}</span><span class="table-secondary">${escapeHtml(asset.hostname || asset.ipAddress || 'Без адреса')}</span></span></div></td><td><span class="type-pill">${escapeHtml(typeNames[asset.type] ?? asset.type)}</span></td><td>${escapeHtml(typeNames[asset.environment] ?? asset.environment)}</td><td><span class="criticality" aria-label="Критичность ${asset.criticality} из 5">${Array.from({ length: 5 }, (_, index) => `<svg class="${index < asset.criticality ? '' : 'dim'}" viewBox="0 0 12 12"><path d="m6 1 1.5 3.1L11 4.6 8.5 7l.6 3.5L6 8.8l-3.1 1.7L3.5 7 1 4.6l3.5-.5L6 1Z"/></svg>`).join('')}</span></td><td>${Number(asset._count?.vulnerabilities) || 0}</td><td><div class="action-group"><button class="mini-button" type="button" title="Изменить актив" aria-label="Изменить актив" data-action="edit-asset" data-id="${asset.id}">${icon('edit')}</button><button class="mini-button is-danger" type="button" title="Удалить актив" aria-label="Удалить актив" data-action="delete-asset" data-id="${asset.id}">${icon('trash')}</button></div></td></tr>`).join('');
}

async function renderAssets() {
  const page = document.getElementById('page-content');
  const search = state.filters.assetSearch;
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем инвентаризацию…</div>';
  const params = new URLSearchParams({ page: '1', limit: '100', sortBy: 'updatedAt', order: 'desc' });
  if (search) params.set('search', search);
  if (state.filters.assetEnvironment) params.set('environment', state.filters.assetEnvironment);
  const result = await api(`/assets?${params}`);
  state.assets = result.data ?? [];
  document.getElementById('nav-asset-count').textContent = result.meta?.total ?? state.assets.length;
  page.innerHTML = `${setPageHeading('Активы', 'Инвентаризация систем, приложений и устройств.', actionButton('Добавить актив', 'new-asset'))}
    ${toolbar({ search, searchPlaceholder: 'Поиск по имени, хосту или IP…', filters: `<select class="filter-select" data-filter="environment"><option value=""${state.filters.assetEnvironment ? '' : ' selected'}>Все среды</option><option value="PRODUCTION"${state.filters.assetEnvironment === 'PRODUCTION' ? ' selected' : ''}>Продакшен</option><option value="STAGING"${state.filters.assetEnvironment === 'STAGING' ? ' selected' : ''}>Тестовая</option><option value="DEV"${state.filters.assetEnvironment === 'DEV' ? ' selected' : ''}>Разработка</option></select>` })}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('server')}Реестр активов</h2><p class="panel-subtitle">${result.meta?.total ?? state.assets.length} записей в инвентаризации</p></div><span class="filter-chip"><i class="status-dot"></i> Синхронизация активна</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Имя актива</th><th>Тип</th><th>Среда</th><th>Важность</th><th>Находки</th><th class="text-right">Действия</th></tr></thead><tbody>${assetRows(state.assets)}</tbody></table></div><div class="table-footer"><span>Показано ${state.assets.length} из ${result.meta?.total ?? state.assets.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

function vulnerabilityRows(rows) {
  if (!rows.length) return emptyRow(6, 'Уязвимости не найдены', 'Попробуйте изменить фильтры или загрузить результаты сканирования.');
  return rows.map((finding) => `<tr><td><span class="cve-code">${escapeHtml(finding.cve?.cveId)}</span><span class="table-secondary">${escapeHtml(finding.cve?.title)}</span></td><td><span class="table-primary">${escapeHtml(finding.asset?.name)}</span><span class="table-secondary">${escapeHtml(finding.asset?.hostname || finding.asset?.ipAddress || '')}</span></td><td>${riskPill(finding.riskLevel)}</td><td><strong>${Number(finding.riskScore) || 0}</strong><span class="muted"> / 100</span></td><td>${statusPill(finding.status)}</td><td>${formatDate(finding.detectedAt)}</td></tr>`).join('');
}

async function renderVulnerabilities() {
  const page = document.getElementById('page-content');
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем находки…</div>';
  const params = new URLSearchParams({ page: '1', limit: '100', sortBy: 'riskScore', order: 'desc' });
  if (state.filters.vulnerabilityRisk) params.set('riskLevel', state.filters.vulnerabilityRisk);
  if (state.filters.vulnerabilityStatus) params.set('status', state.filters.vulnerabilityStatus);
  const result = await api(`/vulnerabilities?${params}`);
  state.vulnerabilities = result.data ?? [];
  document.getElementById('nav-vuln-count').textContent = result.meta?.total ?? state.vulnerabilities.length;
  page.innerHTML = `${setPageHeading('Уязвимости', 'Единый список находок с оценкой риска и связью с активами.')}
    ${toolbar({ showSearch: false, filters: `<select class="filter-select" data-filter="risk"><option value=""${state.filters.vulnerabilityRisk ? '' : ' selected'}>Все уровни риска</option><option value="CRITICAL"${state.filters.vulnerabilityRisk === 'CRITICAL' ? ' selected' : ''}>Критичный</option><option value="HIGH"${state.filters.vulnerabilityRisk === 'HIGH' ? ' selected' : ''}>Высокий</option><option value="MEDIUM"${state.filters.vulnerabilityRisk === 'MEDIUM' ? ' selected' : ''}>Средний</option><option value="LOW"${state.filters.vulnerabilityRisk === 'LOW' ? ' selected' : ''}>Низкий</option></select><select class="filter-select" data-filter="status"><option value=""${state.filters.vulnerabilityStatus ? '' : ' selected'}>Все статусы</option><option value="OPEN"${state.filters.vulnerabilityStatus === 'OPEN' ? ' selected' : ''}>Открытые</option><option value="IN_PROGRESS"${state.filters.vulnerabilityStatus === 'IN_PROGRESS' ? ' selected' : ''}>В работе</option><option value="FIXED"${state.filters.vulnerabilityStatus === 'FIXED' ? ' selected' : ''}>Исправленные</option><option value="ACCEPTED_RISK"${state.filters.vulnerabilityStatus === 'ACCEPTED_RISK' ? ' selected' : ''}>Риск принят</option></select>` })}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('alert')}Реестр уязвимостей</h2><p class="panel-subtitle">${result.meta?.total ?? state.vulnerabilities.length} находок · отсортировано по риску</p></div><span class="filter-chip">Риск от 0 до 100</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>CVE</th><th>Затронутый актив</th><th>Уровень</th><th>Риск</th><th>Статус</th><th>Обнаружена</th></tr></thead><tbody>${vulnerabilityRows(state.vulnerabilities)}</tbody></table></div><div class="table-footer"><span>Показано ${state.vulnerabilities.length} из ${result.meta?.total ?? state.vulnerabilities.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

function scanRows(scans) {
  if (!scans.length) return emptyRow(5, 'Сканирований пока нет', 'Создайте сканирование, чтобы загрузить первые результаты.');
  return scans.map((scan) => {
    let action = '';
    if (scan.status === 'PENDING') action = `<button class="button button-secondary" type="button" data-action="start-scan" data-id="${scan.id}">Запустить</button>`;
    if (scan.status === 'RUNNING') action = `<button class="button button-secondary" type="button" data-action="ingest-scan" data-id="${scan.id}">Загрузить результаты</button><button class="button button-primary" type="button" data-action="complete-scan" data-id="${scan.id}">Завершить</button>`;
    return `<tr><td><span class="table-primary">${escapeHtml(scan.name)}</span><span class="table-secondary">ID ${scan.id}</span></td><td><span class="type-pill">${escapeHtml(typeNames[scan.type] ?? scan.type)}</span></td><td>${statusPill(scan.status)}</td><td>${formatDate(scan.createdAt, true)}</td><td><div class="action-group">${action}</div></td></tr>`;
  }).join('');
}

async function renderScans() {
  const page = document.getElementById('page-content');
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем историю сканирований…</div>';
  const result = await api('/scans?page=1&limit=100&sortBy=createdAt&order=desc');
  const scans = result.data ?? [];
  page.innerHTML = `${setPageHeading('Сканирования', 'Загрузка результатов аудита и контроль жизненного цикла проверок.', actionButton('Новое сканирование', 'new-scan'))}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('scan')}История сканирований</h2><p class="panel-subtitle">Результаты от внешних сканеров и ручных проверок</p></div><span class="filter-chip"><i class="status-dot"></i> API готов к приёму данных</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Название</th><th>Тип</th><th>Статус</th><th>Создано</th><th class="text-right">Действия</th></tr></thead><tbody>${scanRows(scans)}</tbody></table></div><div class="table-footer"><span>Показано ${scans.length} из ${result.meta?.total ?? scans.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

function cveRows(rows) {
  if (!rows.length) return emptyRow(5, 'CVE не найдены', 'Измените строку поиска или фильтр.');
  return rows.map((cve) => `<tr><td><span class="cve-code">${escapeHtml(cve.cveId)}</span></td><td><span class="table-primary">${escapeHtml(cve.title)}</span><span class="table-secondary">${escapeHtml((cve.description ?? '').slice(0, 92))}${cve.description?.length > 92 ? '…' : ''}</span></td><td><strong>${Number(cve.cvssScore).toFixed(1)}</strong></td><td>${riskPill(cve.severity)}</td><td>${cve.exploitAvailable ? '<span class="status-pill status-failed">Эксплойт есть</span>' : '<span class="status-pill status-fixed">Не найден</span>'}</td></tr>`).join('');
}

async function renderCves() {
  const page = document.getElementById('page-content');
  const search = state.filters.cveSearch;
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем базу CVE…</div>';
  const params = new URLSearchParams({ page: '1', limit: '100', sortBy: 'publishedAt', order: 'desc' });
  if (search) params.set('search', search);
  const result = await api(`/cves?${params}`);
  state.cves = result.data ?? [];
  page.innerHTML = `${setPageHeading('База CVE', 'Каталог известных уязвимостей, оценок CVSS и эксплойтов.')}
    ${toolbar({ search, searchPlaceholder: 'Поиск по CVE, названию или описанию…', filters: `<span class="filter-chip">${state.cves.length} записей на странице</span>` })}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('file')}Каталог уязвимостей</h2><p class="panel-subtitle">Сведения из демонстрационного набора VulnGuard</p></div><span class="filter-chip">Severity рассчитывается по CVSS</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Идентификатор</th><th>Описание</th><th>CVSS</th><th>Уровень</th><th>Эксплойт</th></tr></thead><tbody>${cveRows(state.cves)}</tbody></table></div><div class="table-footer"><span>Показано ${state.cves.length} из ${result.meta?.total ?? state.cves.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

function remediationRows(tasks) {
  if (!tasks.length) return emptyRow(6, 'Задач пока нет', 'Назначьте исправление для критичной уязвимости.');
  return tasks.map((task) => `<tr><td><span class="table-primary">${escapeHtml(task.vulnerability?.cve?.cveId ?? `Находка #${task.vulnerabilityId}`)}</span><span class="table-secondary">${escapeHtml(task.vulnerability?.cve?.title ?? '')}</span></td><td><span class="table-primary">${escapeHtml(task.vulnerability?.asset?.name ?? '—')}</span></td><td>${escapeHtml(task.assignee?.fullName ?? task.assignee?.email ?? '—')}</td><td><span class="priority-pill priority-${escapeHtml(String(task.priority).toLowerCase())}">${escapeHtml(task.priority)}</span></td><td>${statusPill(task.status)}</td><td><div class="action-group">${task.status !== 'DONE' && task.status !== 'CANCELLED' ? `<button class="button button-primary" type="button" data-action="complete-task" data-id="${task.id}">${icon('check')}Закрыть</button>` : '—'}</div></td></tr>`).join('');
}

async function renderRemediation() {
  const page = document.getElementById('page-content');
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем план исправлений…</div>';
  const result = await api('/remediation-tasks?page=1&limit=100&sortBy=dueDate&order=asc');
  const tasks = result.data ?? [];
  page.innerHTML = `${setPageHeading('Исправления', 'Назначайте ответственных и отслеживайте закрытие уязвимостей.', actionButton('Новая задача', 'new-task'))}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('check')}План исправлений</h2><p class="panel-subtitle">Создание задачи автоматически переводит находку в работу</p></div><span class="filter-chip">${tasks.filter((task) => task.status !== 'DONE').length} активных задач</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Находка</th><th>Актив</th><th>Исполнитель</th><th>Приоритет</th><th>Статус</th><th class="text-right">Действие</th></tr></thead><tbody>${remediationRows(tasks)}</tbody></table></div><div class="table-footer"><span>Показано ${tasks.length} из ${result.meta?.total ?? tasks.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

function reportRows(reports) {
  if (!reports.length) return emptyRow(4, 'Отчётов пока нет', 'Сформируйте первый снимок состояния системы.');
  return reports.map((report) => `<tr><td><span class="table-primary">${escapeHtml(report.title)}</span><span class="table-secondary">#${report.id}</span></td><td><span class="type-pill">${escapeHtml(typeNames[report.type] ?? report.type)}</span></td><td>${escapeHtml(report.generatedBy?.fullName ?? '—')}</td><td>${formatDate(report.createdAt, true)}</td></tr>`).join('');
}

async function renderReports() {
  const page = document.getElementById('page-content');
  page.innerHTML = '<div class="loading-state"><span class="spinner"></span> Загружаем отчёты…</div>';
  const result = await api('/reports?page=1&limit=100&sortBy=createdAt&order=desc');
  const reports = result.data ?? [];
  page.innerHTML = `${setPageHeading('Отчёты', 'Сохранённые снимки состояния и сводки безопасности.', actionButton('Сформировать отчёт', 'new-report'))}
    <article class="panel table-panel"><div class="panel-header"><div><h2 class="panel-title">${icon('file')}Архив отчётов</h2><p class="panel-subtitle">Отчёт фиксирует данные на момент создания</p></div><span class="filter-chip">${reports.length} сохранено</span></div><div class="data-table-wrap"><table class="data-table"><thead><tr><th>Название</th><th>Тип</th><th>Автор</th><th>Дата создания</th></tr></thead><tbody>${reportRows(reports)}</tbody></table></div><div class="table-footer"><span>Показано ${reports.length} из ${result.meta?.total ?? reports.length}</span><span class="pagination-actions"><span class="page-number">1</span></span></div></article>`;
}

async function renderCurrentView() {
  try {
    const renderers = {
      dashboard: renderDashboard,
      assets: renderAssets,
      vulnerabilities: renderVulnerabilities,
      scans: renderScans,
      cves: renderCves,
      remediation: renderRemediation,
      reports: renderReports,
    };
    await (renderers[state.view] ?? renderDashboard)();
  } catch (error) {
    if (error.status === 401) {
      logOut();
      toast('Сессия завершена. Войдите снова.', true);
      return;
    }
    console.error(error);
    document.getElementById('page-content').innerHTML = `<section class="panel empty-state"><div>${icon('alert')}<strong>Не удалось загрузить раздел</strong><p>${escapeHtml(error.message)}. Проверьте подключение к API и повторите попытку.</p><button class="button button-secondary" type="button" data-action="refresh">Повторить</button></div></section>`;
    toast(error.message, true);
  }
}

function setView(view) {
  if (!titles[view]) return;
  state.view = view;
  document.querySelectorAll('[data-view]').forEach((button) => {
    if (button.classList.contains('nav-link')) button.classList.toggle('is-active', button.dataset.view === view);
  });
  document.getElementById('breadcrumb-title').textContent = titles[view];
  document.getElementById('sidebar').classList.remove('is-open');
  renderCurrentView();
}

function openModal(title, description, form, formName) {
  document.getElementById('modal-root').innerHTML = `<div class="modal-backdrop" data-action="backdrop"><section class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title"><header class="modal-header"><div><h2 id="modal-title">${escapeHtml(title)}</h2><p>${escapeHtml(description)}</p></div><button class="modal-close" type="button" data-action="close-modal" aria-label="Закрыть">${icon('close')}</button></header><form class="modal-form" data-form="${escapeHtml(formName)}">${form}<div class="modal-actions"><button class="button button-secondary" type="button" data-action="close-modal">Отмена</button><button class="button button-primary" type="submit">Сохранить</button></div></form></section></div>`;
}

function assetForm(asset = null) {
  const editing = Boolean(asset);
  const value = (key, fallback = '') => escapeHtml(asset?.[key] ?? fallback);
  return `<div class="form-field"><label for="asset-name">Название актива</label><input class="field-control" id="asset-name" name="name" value="${value('name')}" placeholder="Например, payments-api-02" required maxlength="160" /></div>
    <div class="form-grid"><div class="form-field"><label for="asset-type">Тип</label><select class="field-control" id="asset-type" name="type" required>${['SERVER', 'APPLICATION', 'DATABASE', 'NETWORK_DEVICE', 'WORKSTATION'].map((type) => `<option value="${type}"${asset?.type === type ? ' selected' : ''}>${typeNames[type]}</option>`).join('')}</select></div><div class="form-field"><label for="asset-environment">Среда</label><select class="field-control" id="asset-environment" name="environment">${['PRODUCTION', 'STAGING', 'DEV'].map((type) => `<option value="${type}"${(asset?.environment ?? 'PRODUCTION') === type ? ' selected' : ''}>${typeNames[type]}</option>`).join('')}</select></div></div>
    <div class="form-grid"><div class="form-field"><label for="asset-ip">IP-адрес</label><input class="field-control" id="asset-ip" name="ipAddress" value="${value('ipAddress')}" placeholder="10.20.1.25" /></div><div class="form-field"><label for="asset-host">Имя хоста</label><input class="field-control" id="asset-host" name="hostname" value="${value('hostname')}" placeholder="host.prod.local" /></div></div>
    <div class="form-grid"><div class="form-field"><label for="asset-os">Операционная система</label><input class="field-control" id="asset-os" name="os" value="${value('os')}" placeholder="Ubuntu 24.04" /></div><div class="form-field"><label for="asset-criticality">Бизнес-критичность (1–5)</label><select class="field-control" id="asset-criticality" name="criticality">${[1, 2, 3, 4, 5].map((number) => `<option value="${number}"${Number(asset?.criticality ?? 3) === number ? ' selected' : ''}>${number} — ${['', 'Низкая', 'Ниже средней', 'Средняя', 'Высокая', 'Критичная'][number]}</option>`).join('')}</select></div></div>
    <input type="hidden" name="id" value="${editing ? asset.id : ''}" />`;
}

function openAssetModal(asset = null) {
  openModal(asset ? 'Изменить актив' : 'Добавить актив', asset ? 'Обновите сведения об активе.' : 'Добавьте систему в инвентаризацию VulnGuard.', assetForm(asset), 'asset');
}

function openScanModal() {
  const form = `<div class="form-field"><label for="scan-name">Название сканирования</label><input class="field-control" id="scan-name" name="name" placeholder="Проверка сети за декабрь" required maxlength="160" /></div><div class="form-field"><label for="scan-type">Тип проверки</label><select class="field-control" id="scan-type" name="type"><option value="NETWORK">Сеть</option><option value="WEB">Веб-приложение</option><option value="AUTHENTICATED">С авторизацией</option></select></div><p class="muted small">После создания запустите сканирование и добавьте результаты из внешнего сканера.</p>`;
  openModal('Новое сканирование', 'Создайте задачу проверки инфраструктуры.', form, 'scan');
}

function openIngestModal(scanId) {
  const assetOptions = state.assets.map((asset) => `<option value="${asset.id}">${escapeHtml(asset.name)} · #${asset.id}</option>`).join('');
  const form = `<input type="hidden" name="scanId" value="${Number(scanId)}" /><div class="form-field"><label for="result-asset">Затронутый актив</label><select class="field-control" id="result-asset" name="assetId" required>${assetOptions}</select></div><div class="form-field"><label for="result-cve">Идентификатор CVE</label><input class="field-control" id="result-cve" name="cveId" placeholder="CVE-2023-22515" required /></div><p class="muted small">Можно добавить одну находку за раз. CVE должен уже присутствовать в каталоге.</p>`;
  openModal('Загрузить результат', 'Передайте результат имитации внешнего сканера.', form, 'ingest');
}

function openTaskModal() {
  const vulnerabilityOptions = state.vulnerabilities.map((finding) => `<option value="${finding.id}">#${finding.id} · ${escapeHtml(finding.cve?.cveId)} · ${escapeHtml(finding.asset?.name)}</option>`).join('');
  const form = `<div class="form-field"><label for="task-vulnerability">Уязвимость</label><select class="field-control" id="task-vulnerability" name="vulnerabilityId" required>${vulnerabilityOptions}</select></div><div class="form-grid"><div class="form-field"><label for="task-assignee">ID исполнителя</label><input class="field-control" id="task-assignee" name="assigneeId" type="number" min="1" value="${Number(state.user?.id) || 1}" required /></div><div class="form-field"><label for="task-priority">Приоритет</label><select class="field-control" id="task-priority" name="priority"><option value="URGENT">Срочный</option><option value="HIGH" selected>Высокий</option><option value="MEDIUM">Средний</option><option value="LOW">Низкий</option></select></div></div><div class="form-field"><label for="task-comment">Комментарий</label><textarea class="field-control" id="task-comment" name="comment" rows="3" placeholder="План действий по устранению"></textarea></div>`;
  openModal('Новая задача исправления', 'Назначьте ответственного за устранение уязвимости.', form, 'task');
}

function openReportModal() {
  const form = `<div class="form-field"><label for="report-title">Название отчёта</label><input class="field-control" id="report-title" name="title" placeholder="Еженедельная сводка безопасности" required maxlength="200" /></div><div class="form-field"><label for="report-type">Тип отчёта</label><select class="field-control" id="report-type" name="type"><option value="SUMMARY">Общая сводка</option><option value="BY_ASSET">По активам</option><option value="BY_SEVERITY">По уровню риска</option><option value="REMEDIATION">По исправлениям</option></select></div>`;
  openModal('Сформировать отчёт', 'Будет сохранён снимок текущих данных системы.', form, 'report');
}

function closeModal() {
  document.getElementById('modal-root').innerHTML = '';
}

async function submitModal(form) {
  const values = Object.fromEntries(new FormData(form).entries());
  const formName = form.dataset.form;
  const submit = form.querySelector('[type="submit"]');
  submit.disabled = true;
  try {
    if (formName === 'asset') {
      const body = {
        name: values.name.trim(),
        type: values.type,
        environment: values.environment,
        criticality: Number(values.criticality),
      };
      for (const field of ['ipAddress', 'hostname', 'os']) {
        if (values[field]?.trim()) body[field] = values[field].trim();
      }
      if (values.id) await api(`/assets/${values.id}`, { method: 'PATCH', body: JSON.stringify(body) });
      else await api('/assets', { method: 'POST', body: JSON.stringify(body) });
      toast(values.id ? 'Изменения актива сохранены.' : 'Актив добавлен в инвентаризацию.');
    } else if (formName === 'scan') {
      await api('/scans', { method: 'POST', body: JSON.stringify({ name: values.name.trim(), type: values.type }) });
      toast('Сканирование создано. Его можно запустить в списке.');
    } else if (formName === 'ingest') {
      await api(`/scans/${values.scanId}/results`, { method: 'POST', body: JSON.stringify([{ assetId: Number(values.assetId), cveId: values.cveId.trim() }]) });
      toast('Результат сканирования добавлен.');
    } else if (formName === 'task') {
      const body = {
        vulnerabilityId: Number(values.vulnerabilityId),
        assigneeId: Number(values.assigneeId),
        priority: values.priority,
      };
      if (values.comment?.trim()) body.comment = values.comment.trim();
      await api('/remediation-tasks', { method: 'POST', body: JSON.stringify(body) });
      toast('Задача создана, находка переведена в работу.');
    } else if (formName === 'report') {
      await api('/reports', { method: 'POST', body: JSON.stringify({ title: values.title.trim(), type: values.type, parameters: {} }) });
      toast('Отчёт сформирован и сохранён.');
    }
    closeModal();
    await renderCurrentView();
  } catch (error) {
    toast(error.message, true);
    submit.disabled = false;
  }
}

async function performAction(button) {
  const action = button.dataset.action;
  const id = Number(button.dataset.id);
  try {
    if (action === 'refresh') {
      await renderCurrentView();
      toast('Данные обновлены.');
    } else if (action === 'new-asset') openAssetModal();
    else if (action === 'new-scan') openScanModal();
    else if (action === 'new-task') {
      const result = await api('/vulnerabilities?page=1&limit=100&status=OPEN');
      state.vulnerabilities = result.data ?? [];
      if (!state.vulnerabilities.length) {
        toast('Сначала добавьте находку со статусом OPEN.', true);
        return;
      }
      openTaskModal();
    } else if (action === 'new-report') openReportModal();
    else if (action === 'start-scan') {
      await api(`/scans/${id}/start`, { method: 'POST' });
      toast('Сканирование запущено.');
      await renderCurrentView();
    } else if (action === 'complete-scan') {
      await api(`/scans/${id}/complete`, { method: 'POST', body: JSON.stringify({ outcome: 'COMPLETED' }) });
      toast('Сканирование завершено.');
      await renderCurrentView();
    } else if (action === 'ingest-scan') {
      const assetsResult = await api('/assets?page=1&limit=100');
      state.assets = assetsResult.data ?? [];
      openIngestModal(id);
    } else if (action === 'edit-asset') {
      const asset = state.assets.find((item) => item.id === id) ?? (await api(`/assets/${id}`)).data;
      openAssetModal(asset);
    } else if (action === 'delete-asset') {
      if (!window.confirm('Удалить актив и связанные с ним находки?')) return;
      await api(`/assets/${id}`, { method: 'DELETE' });
      toast('Актив удалён.');
      await renderCurrentView();
    } else if (action === 'complete-task') {
      await api(`/remediation-tasks/${id}`, { method: 'PATCH', body: JSON.stringify({ status: 'DONE' }) });
      toast('Задача закрыта, находка помечена как исправленная.');
      await renderCurrentView();
    } else if (action === 'logout') logOut();
    else if (action === 'close-modal') closeModal();
    else if (action === 'backdrop' && button.classList.contains('modal-backdrop')) closeModal();
    else if (action === 'toggle-password') {
      const password = document.getElementById('login-password');
      password.type = password.type === 'password' ? 'text' : 'password';
    } else if (action === 'menu') document.getElementById('sidebar').classList.toggle('is-open');
  } catch (error) {
    if (error.status === 401) logOut();
    toast(error.message, true);
  }
}

document.addEventListener('click', (event) => {
  const viewButton = event.target.closest('[data-view]');
  if (viewButton) {
    setView(viewButton.dataset.view);
    return;
  }
  const button = event.target.closest('[data-action]');
  if (button?.dataset.action === 'backdrop' && event.target !== button) return;
  if (button) performAction(button);
});

document.addEventListener('submit', (event) => {
  const form = event.target.closest('[data-form]');
  if (form) {
    event.preventDefault();
    submitModal(form);
  }
});

let searchTimer;
document.addEventListener('input', (event) => {
  const input = event.target.closest('[data-filter="search"]');
  if (!input) return;
  const filterKey = state.view === 'assets' ? 'assetSearch' : 'cveSearch';
  state.filters[filterKey] = input.value.trim();
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(renderCurrentView, 320);
});

document.addEventListener('change', (event) => {
  const select = event.target.closest('[data-filter]');
  if (!select || select.dataset.filter === 'search') return;
  if (select.dataset.filter === 'environment') state.filters.assetEnvironment = select.value;
  if (select.dataset.filter === 'status') state.filters.vulnerabilityStatus = select.value;
  if (select.dataset.filter === 'risk') state.filters.vulnerabilityRisk = select.value;
  renderCurrentView();
});

document.getElementById('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('[type="submit"]');
  const errorElement = document.getElementById('login-error');
  submit.disabled = true;
  errorElement.textContent = '';
  try {
    const body = Object.fromEntries(new FormData(form).entries());
    const result = await api('/auth/login', { method: 'POST', body: JSON.stringify(body), publicRequest: true });
    state.token = result.data.token;
    state.user = result.data.user;
    sessionStorage.setItem('vulnguard.token', state.token);
    showApp();
    setView('dashboard');
  } catch (error) {
    errorElement.textContent = error.status === 401 ? 'Почта или пароль указаны неверно.' : error.message;
  } finally {
    submit.disabled = false;
  }
});

async function init() {
  if (!state.token) {
    showLogin();
    return;
  }
  try {
    const result = await api('/auth/me');
    state.user = result.data;
    showApp();
    await renderCurrentView();
  } catch {
    logOut();
  }
}

init();
