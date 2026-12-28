/* One portable file. Treat every value from the scanners as text. */
(function () {
  'use strict';

  const app = document.getElementById('app');
  let report, L = {};
  try {
    L = JSON.parse(document.getElementById('scan-lang').textContent);
    report = JSON.parse(document.getElementById('scan-data').textContent);
  } catch (e) {
    app.className = 'load-error';
    app.textContent = (L.load_error_prefix || 'Error loading scan data: ') + e.message;
    return;
  }
  app.textContent = '';
  document.documentElement.lang = L.lang;

  function add(parent, tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    parent.appendChild(node);
    return node;
  }

  function link(parent, text, href, className) {
    const a = add(parent, 'a', className, text);
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
  }

  function badge(parent, status) {
    const text = L['status_' + status] || status;
    return add(parent, 'span', 'badge b-' + status, text);
  }

  // The verdict and individual statuses come from the same model as the CLI.
  function statusOf(result) {
    const status = (result || {}).status || 'skipped';
    if (status.startsWith('skipped')) return 'skip';
    return ['pass', 'warn', 'fail', 'error', 'inconclusive'].includes(status) ? status : 'error';
  }

  function assessed(status) {
    return ['pass', 'warn', 'fail'].includes(status);
  }

  const target = report.target || {};
  const environment = report.environment || {};
  const verdict = report.verdict || {};
  const assessment = report.assessment;
  const releaseArtifact = assessment?.provenance?.artifact_name;
  const imageFile = assessment?.provenance?.image_file;
  const deliveryNames = {artifact:L.artifact, image:L.image, source:L.source_tree};
  const decisionTones = {ALLOW:'pass', CONDITIONAL:'warn', BLOCK:'fail', REVIEW:'inconclusive'};
  const vexEntries = assessment?.vex?.entries || [];
  const vexKey = (kind, id) => kind + ':' + String(id).trim().toUpperCase();
  const vexIndex = new Map(vexEntries.map(row => [vexKey(row.target, row.id), row]));
  const profile = report.policy?.profile;
  // Early failures have a profile but no completed projection or scanner evidence.
  const product = profile === 'oss-assessment' && (report.policy?.view === 'product-v1' || !!report.error);
  const ciScope = profile === 'oss-assessment' ? L.ci_only : L.ci_review;
  const riskPolicy = report.policy?.risk;
  const risk = riskPolicy?.version === 'risk-v2' ? verdict.risk : null;
  const imageOverlap = risk?.image_overlap?.matched_occurrences > 0 ? risk.image_overlap : null;
  const coverage = report.coverage || {};
  const scanners = report.scanners || {};
  const semgrep = scanners.semgrep || {};
  const deps = scanners.dependencies || {};
  const dependencyName = (deps.target?.kind === 'artifact' || releaseArtifact) ? L.dep_artifact : L.dep_title;
  const fromCatalog = scanners.grype?.input === 'syft-sbom' ||
    scanners.grype?.package_source === 'sbom_catalog';
  const hadolint = scanners.hadolint || {};
  const vt = scanners.virustotal || {};
  const rules = semgrep.findings || [];
  const audits = semgrep.audit?.findings || [];
  const baseline = semgrep.baseline;
  const vulns = deps.vulns || [];
  const priorities = ['urgent', 'high', 'medium', 'low'];
  const signals = {
    new: item => item.is_new === true,
    kev: item => item.kev === true,
    verify: item => item.version_uncertain === true,
    fix: item => !!item.fixed
  };
  const secrets = deps.secrets || [];
  const configs = deps.misconfigurations || [];
  const dockerIssues = hadolint.findings || [];
  const development = scanners.shellcheck?.development_count || 0;
  const extras = [
    ['actionlint', 'actionlint'], ['zizmor', 'zizmor'], ['shellcheck', 'ShellCheck'],
    ['gitleaks', 'Gitleaks'], ['licenses', L.licenses], ['image', L.image], ['antivirus', 'ClamAV']
  ].filter(([key]) => scanners[key]);
  // The evidence in each scanner section stays complete. Only the model
  // determines whether a finding contributes to the product risk score.
  const pipelineTools = new Set(['actionlint', 'zizmor']);
  function separateScope(id) {
    if (!assessment || product) return '';
    if (id === 'licenses') return 'license';
    const scan = scanners[id];
    const n = scan?.count ?? scan?.total ?? (id === 'dependencies' ? depTotal : null);
    const ci = assessment.ci?.by_scanner?.[id] || 0;
    if (pipelineTools.has(id) || (ci && ci === n)) return 'ci';
    if (id === 'shellcheck' && development && development + ci === n) return 'development';
    return '';
  }
  function ciLabel(parent) {
    const tag = add(parent, 'span', 'scope-tag', 'CI/CD');
    tag.title = ciScope;
    return tag;
  }
  function extraScope(key) {
    const scan = scanners[key];
    if (!assessed(statusOf(scan))) return null;
    const [label, value] = key === 'gitleaks' ? [L.commits, scan.commits]
      : key === 'image' ? [L.packages, scan.packages] : [L.files, scan.files_scanned];
    return Number.isInteger(value) && value >= 0 ? [label, value] : null;
  }
  const overall = statusOf(verdict);
  const targetName = target.name || '—';
  const gitURL = repositoryURL();
  const webPath = gitURL && gitURL + (target.provider === 'gitlab' ? '/-/' : '/');
  document.title = L.report_title + ' — ' + targetName;

  function repositoryURL() {
    if (target.provider === 'local') return '';
    if (!target.url && !target.provider && /^[\w.-]+\/[\w.-]+$/.test(targetName)) {
      return 'https://github.com/' + encodePath(targetName);
    }
    try {
      const url = new URL(target.url);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return '';
      return url.href.replace(/\/+$/, '');
    } catch { return ''; }
  }

  function commitURL(sha) {
    return webPath && webPath + 'commit/' + encodeURIComponent(sha);
  }

  function encodePath(path) {
    return path.split('/').map(encodeURIComponent).join('/');
  }

  function locationLink(parent, path, line, ref = target.commit || target.ref || 'HEAD') {
    const file = (path || '').replace(/^(?:\/(?:src|target)|\.)\//, '');
    if (!file) {
      parent.textContent = '—';
      return;
    }
    const label = file + (line > 0 ? ':' + line : '');
    parent.title = label;
    if (!webPath || !ref || [ref, file].some(p => /(^|\/)\.{1,2}(\/|$)|^\//.test(p))) {
      add(parent, 'span', 'ln', label);
      return;
    }
    const href = webPath + 'blob/' + encodePath(ref) + '/' + encodePath(file) + (line > 0 ? '#L' + line : '');
    link(parent, label, href, 'ln');
  }

  const counts = verdict.counts || {};
  const ranked = ['critical', 'high', 'medium', 'low'];
  const depTotal = vulns.length + secrets.length + configs.length;
  const total = verdict.total ?? (depTotal + (semgrep.count || 0) + dockerIssues.length + Number(vt.malicious > 0));
  const usable = coverage.status !== 'failed';
  const unrated = verdict.unrated ?? Math.max(0, total - ranked.reduce((sum, level) => sum + (counts[level] || 0), 0));
  const root = document.documentElement;

  // Inline paths keep local file previews and printed copies independent of a network.
  const paths = {
    logo: 'M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6Z M8 12l3 3 5-6',
    overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    release: 'M4 3h9l7 7-10 10-7-7V3z M7 7h1v1H7Z',
    scope: 'M4 4h16v16H4z M4 10h16 M10 10v10',
    semgrep: 'm7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16',
    dependencies: 'm12 2 9 5v10l-9 5-9-5V7z M3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
    hadolint: 'M5 2h10l4 4v16H5z M14 2v5h5m-11 5h8m-8 4h6',
    virustotal: 'M3 4h18v5H3z M5 9v12h14V9M10 13h4',
    syft: 'M3 6l9-4 9 4-9 4z M3 11l9 4 9-4 M3 16l9 4 9-4',
    trivy: 'M3 8V3h5m8 0h5v5m0 8v5h-5m-8 0H3v-5M4 12h16',
    grype: 'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-2 6 6 6',
    actionlint: 'M4 3h7v7H4z M14 14h7v7h-7z M7 10v7h7',
    zizmor: 'M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6Z M12 8v4m0 4v.1',
    shellcheck: 'M4 5h16v14H4z M7 9l3 3-3 3m6 0h4',
    gitleaks: 'M12 3 3 12l9 9 9-9z M8 7l7 7m-4-4v7',
    licenses: 'M5 2h10l4 4v16H5z M14 2v5h5m-8 9a3 3 0 1 1 2-5',
    image: 'M3 4h18v16H3z M6 8v8m4-8v8m4-8v8m4-8v8',
    antivirus: 'M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6Z M12 9v6m-3-3h6',
    offline: 'M3 4h18v12H3z M12 16v4m-5 0h10',
    diff: 'M3 7h17l-4-4M21 17H4l4 4',
    suppressed: 'M4 4l16 16M2 12c4-5 6-7 10-7s7 2 10 7a23 23 0 0 1-3 4M5 8l-3 4c4 5 6 7 10 7l3-1',
    download: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
    print: 'M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v7H6z',
    moon: 'M20 15a9 9 0 0 1-11-11 9 9 0 1 0 11 11Z',
    sun: 'M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
    commit: 'M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM2 12h6m8 0h6',
    ref: 'M6 3v12m0 0c0-6 12 0 12-7M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM21 5a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
    date: 'M3 5h18v16H3zM7 3v4m10-4v4M3 10h18',
    arrow: 'm9 6 6 6-6 6', up: 'M12 20V4m-6 6 6-6 6 6',
    check: 'm4 12 5 5L20 6', attention: 'M12 3 2 21h20ZM12 10v4m0 3v.1'
  };
  function svg(parent, name, attributes) {
    const element = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [k,v] of Object.entries(attributes)) element.setAttribute(k, v);
    parent.append(element);
    return element;
  }
  function icon(parent, name) {
    const el = svg(parent, 'svg', {class:'icon',viewBox:'0 0 24 24', 'aria-hidden':true});
    svg(el, 'path', {d:paths[name]});
  }
  function control(parent, label, name, fn, className = '') {
    const button = add(parent, 'button', 'control ' + className);
    button.type = 'button';
    button.setAttribute('aria-label', label);
    button.title = label;
    button.onclick = fn;
    if (name) icon(button, name);
    if (className !== 'theme') add(button, 'span', '', label);
    return button;
  }
  function downloadJSON(filename, content) {
    const url = URL.createObjectURL(new Blob([content], {type:'application/json'}));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const header = add(app, 'header', 'masthead');
  const brand = add(header, 'a', 'brand');
  brand.href = '#overview';
  icon(add(brand, 'span', 'logo'), 'logo');
  add(brand, 'span', '', 'OSS Scanner');
  add(header, 'span', 'mast-title', L.report_title);
  const actions = add(header, 'div', 'actions');
  const theme = control(actions, L.theme_toggle_title, null, () => setTheme(root.dataset.theme !== 'dark'), 'theme');
  theme.id = 'themebtn';
  function setTheme(dark) {
    root.dataset.theme = dark ? 'dark' : 'light';
    theme.replaceChildren();
    icon(theme, dark ? 'sun' : 'moon');
    theme.setAttribute('aria-pressed', String(dark));
  }
  setTheme(root.dataset.theme === 'dark');
  control(actions, L.print, 'print', () => window.print(), 'print');
  control(actions, L.download, 'download', () =>
    downloadJSON('report.json', document.getElementById('scan-data').textContent.trim()), 'primary');
  const nav = add(app, 'nav', 'navigation');
  nav.setAttribute('aria-label', L.navigation);
  function jump(id, label, count) {
    const a = add(nav, 'a', 'navitem');
    a.href = id === 'overview' ? '#overview' : '#sec-' + id;
    icon(a, id);
    add(a, 'span', '', label);
    if (count != null) {
      const metric = add(a, 'b', '', count);
      if (id === 'semgrep' && semgrep.audit) metric.title = 'Security · ' + count;
      if (separateScope(id)) {
        metric.classList.add('separate');
        metric.textContent = {ci:'CI/CD', development:'DEV', license:L.separate}[separateScope(id)];
        metric.title = L.outside_score + ' · ' + count;
      }
    }
  }
  jump('overview', L.overview);
  if (assessment) {
    jump('release', L.release);
    if (!product) jump('scope', L.outside_score);
  }
  if (report.diff) jump('diff', L.diff_title);
  if (report.suppressed?.length) jump('suppressed', L.suppressed_title, report.suppressed.length);
  const page = add(app, 'main', 'page');
  const overview = add(page, 'section', assessment ? 'overview adoption' : 'overview');
  overview.id = 'overview';
  const intro = add(overview, 'div', 'intro');
  const repo = targetName.split('/').pop();
  const owner = targetName.slice(0, targetName.lastIndexOf('/') + 1);
  const title = add(intro, 'h1');
  if (owner) add(title, 'span', 'owner', owner.slice(0, -1) + ' / ');
  if (gitURL) link(title, repo, gitURL);
  else title.append(repo);
  const meta = add(intro, 'div', 'metadata');
  function fact(name, text, url) {
    const el = add(meta, 'span');
    icon(el, name);
    const value = url ? link(el, text, url) : add(el, 'span', '', text);
    value.title = L['label_' + name] + ' · ' + (target[name] || text);
  }
  fact('ref', assessment?.provenance?.ref || target.ref || 'HEAD');
  if (target.commit) fact('commit', target.commit.slice(0, 8), commitURL(target.commit));
  function dateText(value) {
    if (!value) return '—';
    const date = new Date(value);
    const format = {day:'numeric', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit', timeZone:'UTC'};
    return Number.isNaN(+date) ? value : date.toLocaleString(L.lang, format) + ' UTC';
  }
  if (target.date) fact('date', dateText(target.date));
  if (environment.offline) fact('offline', L.label_offline);
  if (assessment) {
    const label = add(meta, 'span', 'profile-label', L['profile_' + profile] || profile);
    label.title = L['purpose_' + profile] || '';
  }

  const hero = add(overview, 'div', 'hero');
  // Decorative contour lines. Every data graphic below has a numeric text equivalent.
  const mesh = svg(hero, 'svg', {class:'mesh',viewBox:'0 0 640 224',preserveAspectRatio:'none','aria-hidden':true});
  for (let n = 0; n < 44; n++) {
    svg(mesh, 'path', {d:'M-10 ' + (160 + n*2) + ' C 155 ' + (260 - n*5) + ' 178 ' + (-70 + n*5.2) +
      ' 338 ' + (90 + n*2.7) + ' S 536 ' + (185 - n*5.8) + ' 660 ' + (20 + n*3.1)});
  }
  const headline = add(hero, 'div', 'headline');
  const decision = assessment?.decision;
  const tone = decisionTones[decision] || overall;
  const tag = add(headline, 'div', 'status b-' + tone);
  icon(tag, tone === 'pass' ? 'check' : 'attention');
  add(tag, 'span', '', decision || verdict.status?.toUpperCase() || '—');
  add(headline, 'h2', '', L['decision_' + decision] || L['title_' + overall]);
  function riskText(template) {
    return template.replace('{SCORE}', verdict.score ?? '—')
      .replace('{WARN}', riskPolicy.warn_at).replace('{FAIL}', riskPolicy.fail_at);
  }
  function trigger(parent) {
    if (risk && L['trigger_' + risk.trigger]) {
      add(parent, 'p', 'risk-trigger', riskText(L['trigger_' + risk.trigger]));
    }
  }
  if (!assessment) trigger(headline);
  // The leading score reason is already expressed in the trigger line.
  const scoreTriggered = ['score_fail', 'score_warn'].includes(risk?.trigger);
  const reasons = assessment?.reasons || (verdict.reasons || []).slice(scoreTriggered ? 1 : 0);
  const summary = add(headline, 'div', 'summary');
  if (reasons.length && !report.error) reasons.forEach(reason => add(summary, 'span', '', reason));
  else if (!scoreTriggered) add(summary, 'span', '', verdict.summary || L.scan_error);
  const score = add(hero, 'div', 'score');
  add(score, 'span', 'caption', assessment ? L.product_score : L.risk_score);
  const points = add(score, 'div');
  add(points, 'strong', '', verdict.score ?? '—');
  add(points, 'span', '', ' / 100');

  function number(value) {
    return Number.isFinite(value) ? value.toLocaleString(L.lang) : '—';
  }

  function decisionLabel(parent, value) {
    const label = add(parent, 'strong', 'decision b-' + (decisionTones[value] || 'skip'), value || '—');
    label.title = L['decision_' + value] || L.unknown;
  }

  function renderDeliveries(release, head) {
    const choices = ['artifact','image'].filter(kind => assessment.deliveries?.[kind]);
    if (!choices.length) return;
    if (choices.length === 2) {
      const preferred = assessment.preferred;
      const bothBlocked = choices.every(kind => assessment.deliveries[kind].decision === 'BLOCK');
      add(head, 'span', 'preference', choices.includes(preferred)
        ? L.preferred + ' · ' + deliveryNames[preferred]
        : bothBlocked ? L.both_blocked : L.no_preference);
    }
    const list = add(release, 'div', 'deliveries');
    for (const kind of choices) {
      const item = assessment.deliveries[kind];
      const box = add(list, 'div', 'delivery');
      box.dataset.delivery = kind;
      const row = add(box, 'div', 'panel-head');
      const name = add(row, 'a', '', deliveryNames[kind]);
      name.href = kind === 'image' ? '#sec-image' : '#sec-dependencies';
      icon(name, 'arrow');
      decisionLabel(row, item.decision);
      const stats = add(box, 'div', 'delivery-metrics');
      add(stats, 'span', '', L.advisory_ids + ' · ' + number(item.advisories));
      const uncapped = Number.isFinite(item.points) && item.points !== item.score;
      const text = (uncapped ? number(item.points) + ' → ' : '') +
        (Number.isFinite(item.score) ? number(item.score) + '/100' : '—');
      add(stats, 'span', '', L.risk_score + ' · ' + text).title = L.delivery_score;
      if (item.coverage && item.coverage !== 'complete') {
        add(stats, 'span', 'needs-update', L['coverage_' + item.coverage]);
      }
      const additional = (item.reasons || []).filter(reason => !reasons.includes(reason));
      for (const reason of additional) add(box, 'p', '', reason);
    }
    if (choices.includes('image') && imageFile?.matches_artifact && scanners.image?.advisories != null) {
      add(release, 'p', 'delivery-note', L.delivery_overlap
        .replace('{N}', number(scanners.image.advisories))
        .replace('{ALL}', number(assessment.deliveries.image.advisories)));
    }
  }

  function renderTrust(release, trust) {
    if (!trust || (trust.status === 'not_requested' && !releaseArtifact)) return;
    const box = add(release, 'div', 'publisher');
    const check = (name, status, kind) => {
      const block = add(box, 'span', '', name + ' · ');
      block.dataset.trust = kind;
      const color = {verified:'verified', failed:'mismatch', unavailable:'unknown'}[status];
      add(block, 'b', color ? 'state-' + color : '', L['trust_' + status] || L.unknown);
    };
    const checks = [['signature',L.signature], ['slsa',L.slsa]];
    if (trust.status === 'not_requested' ||
        checks.every(([kind]) => (trust[kind]?.status || 'not_requested') === 'not_requested')) {
      check(L.publisher, trust.status, 'publisher');
      return;
    }
    for (const [kind,label] of checks) {
      check(label, trust[kind]?.status, kind);
    }
  }

  function disclosure(parent, kind, name, subtitle) {
    const box = add(parent, 'details', 'release-detail ' + kind);
    const summary = add(box, 'summary', '', name);
    if (subtitle) add(summary, 'span', '', subtitle);
    return box;
  }

  function renderUpgrades(release, upgrades) {
    // The listed fixes can refer to different advisories or release branches.
    // Never turn a list of candidate versions into a single "safe" version.
    const rows = upgrades.filter(row => row.fixes?.length || row.candidate);
    if (!rows.length) return;
    const names = [...new Set(rows.map(row => row.package))];
    const text = names.slice(0, 2).join(', ') + (names.length > 2 ? '  +' + (names.length - 2) : '');
    const box = disclosure(release, 'upgrades', L.upgrades, text);
    add(box, 'p', '', L.upgrades_note);
    table(box, [L.dep_scope, L.dep_th_pkg, L.installed, L.advisory_ids, L.candidate], rows, (tr, row) => {
      add(tr, 'td', '', deliveryNames[row.target] || '—');
      const jump = add(add(tr, 'td', 'mono-cell'), 'button', 'find-package', row.package);
      jump.type = 'button';
      jump.title = L.find_package;
      jump.onclick = () => findPackage(row.target, row.package);
      add(tr, 'td', 'mono-cell', row.installed || '—');
      const count = add(tr, 'td', '', number(row.advisories));
      if (Number.isInteger(row.with_fix) && row.with_fix < row.advisories) {
        add(count, 'p', 'needs-update', L.app_with_fix + ' · ' + number(row.with_fix));
      }
      const cell = add(tr, 'td', 'mono-cell fix-versions');
      add(cell, 'strong', '', row.candidate || '—');
      if (row.fixes?.length && (row.fixes.length !== 1 || row.fixes[0] !== row.candidate)) {
        const list = add(cell, 'details');
        add(list, 'summary', '', L.fix_versions + ' · ' + row.fixes.length);
        add(list, 'span', '', row.fixes.join(', '));
      }
    }, 1);
  }

  function renderHistory(release, history) {
    if (!history?.length) return;
    const current = {date:target.date, ref:target.ref, commit:target.commit, decision,
      score:verdict.score, points:risk?.points, advisories:assessment.applicability?.advisories};
    const previous = history[history.length - 1];
    const change = L.uncapped + ' · ' + number(previous.points) + ' → ' + number(current.points);
    const box = disclosure(release, 'run-history', L.run_history, change);
    const rows = [current, ...history.slice().reverse()];
    const max = rows.reduce((n, item) => Number.isFinite(item.points) ? Math.max(n, item.points) : n, 0);
    add(box, 'p', '', L.history_note);
    table(box, [L.label_date,L.label_ref,L.admission,L.advisory_ids,L.risk_score,L.uncapped], rows, (tr, row) => {
      const date = add(tr, 'td', '', dateText(row.date));
      if (row === current) add(date, 'small', '', L.current_run);
      const ref = add(tr, 'td', 'mono-cell', row.ref || '—');
      if (row.commit) add(ref, 'small', '', row.commit.slice(0, 8)).title = row.commit;
      decisionLabel(add(tr, 'td'), row.decision);
      add(tr, 'td', '', number(row.advisories));
      add(tr, 'td', '', number(row.score));
      const metric = add(tr, 'td', 'history-points', number(row.points));
      if (max && row.points > 0) {
        const track = add(metric, 'div', 'risk-track');
        track.setAttribute('aria-hidden', 'true');
        add(track, 'i').style.width = (row.points / max * 100) + '%';
      }
    }, 1);
  }

  function vexLabel(parent, kind, id) {
    const row = vexIndex.get(vexKey(kind, id));
    if (!row) return;
    const label = add(parent, 'details', 'vex-label');
    add(label, 'summary', '', 'VEX · ' + (L['vex_' + row.status] || L.unknown));
    add(label, 'p', '', row.reason || L.vex_note);
  }

  function renderVex(release, vex) {
    if (!vexEntries.length && !vex?.author) return;
    const unmatched = vex.unmatched ? ' / ' + L.vex_unmatched + ' · ' + vex.unmatched : '';
    const box = disclosure(release, 'vex', L.vex, L.vex_matches + ' · ' + vex.matched + unmatched);
    add(box, 'p', '', L.vex_note);
    if (vex.author) add(box, 'p', '', [vex.author, vex.timestamp].filter(Boolean).join(' · '));
    if (!vexEntries.length) return;
    table(box, [L.dep_scope,L.image_advisory,L.sem_state,L.vex_reason], vexEntries, (tr, row) => {
      add(tr, 'td', '', deliveryNames[row.target] || '—');
      add(tr, 'td', 'mono-cell', row.id);
      add(tr, 'td', '', L['vex_' + row.status] || L.unknown);
      add(tr, 'td', '', row.reason || '—');
    }, 1);
  }

  function releasePanel() {
    const info = assessment.provenance || {};
    const release = add(overview, 'section', 'release-panel panel');
    release.id = 'sec-release';
    const head = add(release, 'div', 'panel-head');
    add(head, 'h2', '', L.release);
    renderDeliveries(release, head);
    renderTrust(release, assessment.trust);
    renderUpgrades(release, assessment.upgrades || []);
    renderVex(release, assessment.vex);
    renderHistory(release, report.history);
    const provenance = release.querySelector('.deliveries') ? disclosure(release, 'verification', L.verification) : release;
    if (provenance !== release) {
      provenance.open = !info.source_verified || (info.artifact_sha256 && !info.artifact_verified) ||
        (scanners.image?.archive_sha256 && !info.image_verified) || info.image_revision_match === false ||
        imageFile?.matches_artifact === false;
    }
    const identity = add(provenance, 'div', 'identity');
    let detail = add(identity, 'dl');
    function pair(label, text, state) {
      add(detail, 'dt', '', label);
      return add(detail, 'dd', state ? 'state-' + state : '', text);
    }
    function verification(label, verified) {
      pair(label, verified ? L.verified : L.unverified, verified ? 'verified' : 'unknown');
    }
    verification(L.release_source, info.source_verified);
    if (info.artifact_name) pair(L.artifact, info.artifact_name);
    if (info.artifact_sha256) verification(L.artifact_hash, info.artifact_verified);
    const age = Number.isFinite(info.age_days) ? ' · ' + L.age_days.replace('{N}', info.age_days) : '';
    pair(L.commit_age, (L['maintenance_' + assessment.maintenance] || L.unknown) + age);
    if (scanners.image?.archive_sha256 || imageFile) detail = add(identity, 'dl');
    if (scanners.image?.archive_sha256) {
      verification(L.image_tar_sha, info.image_verified);
      const match = info.image_revision_match;
      pair(L.image_revision, match == null ? L.unknown : match ? L.same : L.different,
        match == null ? '' : match ? 'verified' : 'mismatch');
    }
    if (imageFile) {
      pair(L.image_file, imageFile.path);
      if (typeof imageFile.matches_artifact === 'boolean') {
        pair(L.image_match, imageFile.matches_artifact ? L.digests_same : L.digests_different,
          imageFile.matches_artifact ? 'verified' : 'unknown').classList.add('file-match');
      }
    }
    const digests = [
      [L.label_commit, info.commit || target.commit], [L.expected_commit, info.expected_commit],
      [L.commit_date, info.commit_date], [L.artifact_hash, info.artifact_sha256],
      [L.source_archive_hash, info.source_archive_sha256], [L.image_tar_sha, scanners.image?.archive_sha256],
      [L.image_file_hash, imageFile?.sha256]
    ].filter(([,value]) => !!value);
    if (digests.length) {
      const details = add(provenance, 'details', 'identifiers');
      add(details, 'summary', '', L.identifiers);
      for (const [label, value] of digests) {
        add(details, 'p', '', label);
        add(details, 'code', '', value);
      }
      add(details, 'p', 'disclaimer', L.integrity_note);
    }
  }
  if (assessment) releasePanel();

  const tools = [
    ['semgrep','Semgrep',L.files,semgrep.files_scanned],
    ['trivy','Trivy',L.packages,scanners.trivy?.packages],
    ['syft','Syft',L.packages,scanners.syft?.packages],
    ['grype','Grype',scanners.grype?.package_source === 'match_proxy' ? L.matched : L.packages,scanners.grype?.packages],
    ['hadolint','Hadolint',L.files,hadolint.files_scanned],
    ['virustotal','VirusTotal',L.engines,vt.evaluated ?? vt.engines],
    ...extras.map(([key, name]) => [key, name, ...(extraScope(key) || [L.findings, scanners[key].count])])
  ].filter(([key]) => scanners[key]);
  if (assessment) {
    // Product evidence appears before separate licensing and CI/CD reviews.
    const order = ['trivy','syft','grype','image','antivirus','virustotal','semgrep',
      'gitleaks','hadolint','shellcheck','licenses','actionlint','zizmor'];
    tools.sort(([a],[b]) => order.indexOf(a) - order.indexOf(b));
  }
  const coverageBox = add(overview, 'div', 'coverage-box panel');
  const covHead = add(coverageBox, 'div', 'panel-head');
  add(covHead, 'h2', '', product ? L.scan_steps : L.coverage);
  add(covHead, 'span', 'cover ' + coverage.status, L['coverage_' + coverage.status]);
  const progress = add(coverageBox, 'div', 'progress');
  const fraction = add(progress, 'div', 'fraction');
  add(fraction, 'strong', '', coverage.completed ?? 0);
  add(fraction, 'span', '', ' / ' + (coverage.requested ?? 0));
  const segments = add(progress, 'div', 'segments');
  segments.setAttribute('aria-label', L.coverage_count.replace('{DONE}',coverage.completed).replace('{TOTAL}',coverage.requested));
  const registry = add(coverageBox, 'div', 'registry');
  registry.id = 'scanners';
  tools.forEach(([key, name, label, n]) => {
    const item = scanners[key] || {};
    const status = statusOf(item);
    const section = ['syft','trivy','grype'].includes(key) ? 'dependencies' : key;
    if (status !== 'skip') add(segments, 'span', assessed(status) ? 'done' : 'pending').title = name;
    const row = add(registry, 'a', 'scanner');
    row.dataset.tool = key;
    row.href = '#sec-' + section;
    const reasonKey = key === 'virustotal' ? 'vt_' : key === 'semgrep' ? 'sem_' : 'extra_';
    row.title = L[reasonKey + item.reason] || L[item.reason] || item.error_message || name;
    icon(add(row, 'span', 'tool-icon'), key);
    const toolName = add(row, 'strong', '', name);
    const separate = separateScope(key);
    if (separate === 'ci') ciLabel(toolName);
    if (item.reason === 'stale_database') add(row, 'span', 'metric needs-update', L.db_update);
    else if (assessed(status) && key === 'grype' && fromCatalog) {
      add(row, 'span', 'metric', 'SBOM · Syft');
    }
    else if (product && assessed(status) && ['trivy','grype'].includes(key)) {
      add(row, 'span', 'metric', item.input === 'artifact' ? L.artifact : L.source_tree);
    }
    else if (assessment && assessed(status) && Number.isInteger(item.product_packages)) {
      add(row, 'span', 'metric', L.product_packages + ' · ' + item.product_packages);
    }
    else add(row, 'span', 'metric', assessed(status) && n != null ? label + ' · ' + n : '—');
    if (separate && assessed(status)) {
      const marker = add(row, 'span', 'badge b-skip', L.separate);
      marker.title = {license:L.license_only, ci:ciScope, development:L.dev_scope}[separate];
    } else if (key === 'syft' && status === 'pass') {
      add(row, 'span', 'badge b-inventory', L.sbom_created);
    } else badge(row, status);
    icon(row, 'arrow');
  });

  const distribution = add(overview, 'div', 'distribution panel');
  const distHead = add(distribution, 'div', 'panel-head');
  add(distHead, 'h2', '', assessment ? L.product_findings : L.severity);
  if (assessment) {
    const technical = add(distHead, 'strong', 'technical b-' + overall, verdict.status?.toUpperCase());
    technical.title = L.technical;
    technical.setAttribute('aria-label', L.technical + ' · ' + technical.textContent);
  }
  const distBody = add(distribution, 'div', 'dist-body');
  const ring = add(distBody, 'div', 'ring');
  const figure = svg(ring, 'svg', {viewBox:'0 0 140 140','aria-hidden':true});
  const circle = {cx:70,cy:70,r:60,pathLength:100,fill:'none'};
  svg(figure, 'circle', {...circle,stroke:'var(--track)'});
  const inside = add(ring, 'div', 'number');
  if (total >= 1000) inside.classList.add('wide');
  add(inside, 'b', '', usable ? total : '—');
  add(inside, 'span', '', L.findings);
  const legend = add(distBody, 'div', 'legend');
  let offset = 0;
  [...ranked, 'unrated'].forEach(level => {
    const n = level === 'unrated' ? unrated : counts[level] || 0;
    const color = 'var(--sev-' + level + ')';
    const share = total && usable ? n * 100 / total : 0;
    if (share) {
      const dash = share === 100 ? 100 : share - Math.min(1, share / 8);
      svg(figure, 'circle', {...circle,stroke:color,'stroke-dasharray':dash + ' ' + (100-dash),'stroke-dashoffset':-offset});
      offset += share;
    }
    const row = add(legend, 'div', 'legend-row');
    row.style.setProperty('--tone', color);
    add(row, 'i');
    add(row, 'span', '', level === 'unrated' ? L.unrated : L['dep_chip_' + level]);
    add(row, 'b', '', usable ? n : '—');
  });
  function quickLink(id, label) {
    const jump = add(distribution, 'a', 'quick-link ' + (id === 'semgrep' ? 'audit' : id) + '-summary', label);
    jump.href = '#sec-' + id;
    icon(jump, 'arrow');
  }
  for (const key of ['kev', 'verify', 'new', 'fix']) {
    const count = vulns.filter(row => (!assessment || !row.ci_only) && signals[key](row)).length;
    if (!count) continue;
    quickLink('dependencies', L['dep_summary_' + key].replace('{N}', count));
    break;
  }
  if (semgrep.audit?.count) {
    quickLink('semgrep', L.sem_outside.replace('{N}', semgrep.audit.count));
  }
  if (assessment) {
    trigger(distribution);
    const applicability = assessment.applicability;
    if (applicability) {
      const signals = add(distribution, 'div', 'advisory-signals');
      add(signals, 'h3', '', L.applicability);
      const list = add(signals, 'dl');
      for (const key of ['advisories','known_exploited','high_epss','with_fix','unconfirmed']) {
        const label = add(list, 'dt', '', L['app_' + key]);
        const covered = {known_exploited:applicability.kev_coverage, high_epss:applicability.epss_coverage}[key];
        const n = covered === 0 && applicability.advisories > 0 ? L.unknown : applicability[key];
        if (covered > 0 && covered < applicability.advisories) {
          add(label, 'small', '', L.signal_coverage.replace('{N}',covered).replace('{TOTAL}',applicability.advisories));
        }
        const metric = add(list, 'dd', n > 0 && key === 'known_exploited' ? 'p-urgent' : '', n ?? '—');
        metric.dataset.signal = key;
      }
      add(signals, 'p', '', L.applicability_note);
    }
  }
  // The model owns all arithmetic, including overlap removal and rounding.
  if (risk && Number.isFinite(verdict.score)) {
    const breakdown = add(distribution, 'div', 'risk-breakdown');
    const head = add(breakdown, 'div', 'panel-head');
    const fmt = new Intl.NumberFormat(L.lang, {maximumFractionDigits:2});
    add(head, 'h3', '', L.risk_breakdown);
    add(head, 'strong', 'risk-sum', fmt.format(risk.points) +
      (risk.points === verdict.score ? '' : ' → ' + verdict.score));
    const labels = {...Object.fromEntries(extras), dependencies:dependencyName, semgrep:'Semgrep Security',
      semgrep_zizmor:'Semgrep + zizmor', hadolint:'Hadolint', secrets:L.dep_secrets_title, virustotal:'VirusTotal'};
    const components = Object.entries(risk.components || {}).sort((a,b) => b[1] - a[1]);
    for (const [key, value] of components) {
      if (!Number.isFinite(value) || value <= 0) continue;
      const row = add(breakdown, 'div', 'risk-part');
      row.dataset.component = key;
      add(row, 'span', '', labels[key] || key);
      const track = add(row, 'span', 'risk-track');
      track.setAttribute('aria-hidden', 'true');
      add(track, 'i').style.width = (value / risk.points * 100) + '%';
      add(row, 'strong', '', fmt.format(value));
    }
    if (imageOverlap) {
      const note = add(breakdown, 'p', 'risk-image-overlap');
      add(note, 'a', '', L.image_risk.replace('{N}', imageOverlap.additional_advisories)
        .replace('{TOTAL}', scanners.image.count)).href = '#sec-image';
      if (imageOverlap.additional_advisories && risk.components.image === 0) {
        note.append(' ' + L.image_unrated);
      }
    }
    add(breakdown, 'p', 'risk-thresholds', riskText(L.risk_thresholds));
    if (risk.points !== verdict.score) add(breakdown, 'p', '', L.risk_rounding.replace('{CAP}', riskPolicy.cap));
  }
  const policy = add(distribution, 'details', 'policy');
  add(policy, 'summary', '', L.policy);
  add(policy, 'p', '', product ? L.product_policy : assessment ? L.adoption_policy : L.distrib_policy);
  if (risk) {
    const weights = riskPolicy.weights;
    if (weights) {
      const format = number => number.toLocaleString(L.lang);
      const series = scale => ranked.map(key => format(scale[key])).join(' / ');
      add(policy, 'p', '', L.risk_weights.replace('{STANDARD}', series(weights.standard))
        .replace('{SEMGREP}', series(weights.semgrep)).replace('{ERROR}', format(weights.hadolint.error))
        .replace('{WARNING}', format(weights.hadolint.warning)).replace('{SECRET}', format(weights.secret))
        .replace('{MALWARE}', format(weights.malware)));
    }
    if (assessment && !product && scanners.image) add(policy, 'p', '', L.image_policy);
    else if (!assessment && extras.length) add(policy, 'p', '', L.risk_overlap);
  } else if (extras.length) add(policy, 'p', '', L.extra_policy);
  if (!assessment && report.policy?.overlap === 'strongest-v1') add(policy, 'p', '', L.extra_overlap);
  if (environment.rules || environment.databases || environment.bundle_id) {
    const env = add(distribution, 'details', 'policy environment');
    const title = add(env, 'summary', '', L.env_title);
    const list = add(env, 'dl');
    function entry(label, text) {
      add(list, 'dt', '', label);
      return add(list, 'dd', '', text);
    }
    if (environment.bundle_id) {
      const bundle = entry(L.env_bundle, environment.bundle_id);
      if (environment.bundle_sha256) add(bundle, 'code', '', environment.bundle_sha256);
    }
    if (environment.rules) {
      const {source, digest} = environment.rules;
      const ruleInfo = entry('Semgrep', L['rules_' + source] || source);
      if (digest) add(ruleInfo, 'code', '', digest);
    }
    if (report.policy?.strict) entry(L.env_policy, L.env_strict);
    let warning = scanners.antivirus?.reason === 'stale_database';
    if (warning) entry('ClamAV', L.db_stale).className = 'needs-update';
    for (const [key, db] of Object.entries(environment.databases || {})) {
      if (!db || !db.status) continue;
      const name = {trivy: 'Trivy', grype: 'Grype'}[key] || key;
      const row = entry(name, L['db_' + db.status] || db.status);
      if (Number.isFinite(db.age_hours)) row.append(' · ' + db.age_hours + ' ' + L.env_hours);
      if (db.built_at) add(row, 'small', '', db.built_at);
      if (['stale', 'expired', 'missing'].includes(db.status) || (environment.offline && db.status === 'unknown')) {
        row.className = 'needs-update';
        warning = true;
      }
    }
    if (warning) add(title, 'span', 'needs-update', ' · ' + L.db_update);
    env.open = warning || (!product && extras.length >= 3);
  }
  if (assessment && !product) {
    const outside = add(overview, 'section', 'scope-panel panel');
    outside.id = 'sec-scope';
    add(outside, 'h2', '', L.outside_score);
    const ci = assessment.ci || {};
    const pipeline = add(outside, 'div', 'pipeline');
    const label = add(pipeline, 'h3', '', 'CI/CD');
    add(label, 'b', '', ci.total ?? '—');
    if (ci.highest_severity) add(label, 'small', '', L.ci_max + ' · ' + ci.highest_severity.toUpperCase());
    add(pipeline, 'p', '', ciScope);
    const pipelineLinks = add(pipeline, 'div', 'scope-links');
    const names = {dependencies: dependencyName, ...Object.fromEntries(tools)};
    for (const [key, count] of Object.entries(ci.by_scanner || {})) {
      if (!names[key] || !scanners[key] || !count) continue;
      const a = add(pipelineLinks, 'a', '', names[key] + ' · ' + count);
      a.href = '#sec-' + key;
    }
    if (development) {
      outside.classList.add('with-dev');
      const dev = add(outside, 'div', 'dev-review');
      add(dev, 'h3', '', L.dev_files);
      add(dev, 'p', '', L.dev_scope);
      const a = add(add(dev, 'div', 'scope-links'), 'a', '', 'ShellCheck · ' + development);
      a.href = '#sec-shellcheck';
      icon(a, 'arrow');
    }
    const license = assessment.license || {};
    const legal = add(outside, 'div', 'license-review');
    add(add(legal, 'h3', '', L.licenses), 'b', '', license.decision || 'UNKNOWN');
    add(legal, 'p', '', L['license_' + license.decision] || L.license_UNKNOWN);
    if (scanners.licenses) {
      const a = add(add(legal, 'div', 'scope-links'), 'a', '', L.findings + ' · ' + (license.count ?? '—'));
      a.href = '#sec-licenses';
      icon(a, 'arrow');
    }
  }
  const mainHead = add(page, 'h2', 'results-heading', assessment ? L.scanner_evidence : L.results);
  if (!assessment) add(mainHead, 'span', '', usable ? total : '—');

  // Search and severity filters share the same selection state for each section.
  function filters(body, options) {
    const {prefix, id, levels, levelOf, search, render} = options;
    const counterKey = options.key || (prefix === 'sem' ? '' : prefix);
    let rows = options.rows;
    const toolbar = add(body, 'div', 'toolbar');
    const box = add(toolbar, 'div', 'search');
    const input = add(box, 'input');
    input.type = 'search';
    input.placeholder = options.placeholder || L[prefix + '_search_placeholder'];
    input.setAttribute('aria-label', input.placeholder);
    input.autocomplete = 'off';
    const list = add(body, 'div');
    list.id = id;
    let selected = 'all';
    let index;
    function refresh() {
      const q = input.value.toLowerCase().trim();
      if (q && !index) index = rows.map(row => search(row).toLowerCase());
      const matches = rows.filter((row, i) =>
        (selected === 'all' || selected === levelOf(row)) && (!q || index[i].includes(q)));
      list.textContent = '';
      if (matches.length) render(list, matches);
      else add(list, 'div', 'empty', rows.length ? L[prefix + '_filter_empty'] : options.empty);
    }
    const other = [...new Set(rows.map(levelOf))].filter(key => key !== 'all' && !levels.includes(key));
    const counters = new Map();
    const buttons = ['all', ...levels, ...other].map(level => {
      const chip = add(toolbar, 'button', 'chip');
      chip.type = 'button';
      chip.dataset[prefix === 'hado' ? 'level' : 'sev'] = level;
      if (level !== 'all') {
        const color = {error: 'high', warning: 'medium'}[level] || (ranked.includes(level) ? level : 'unrated');
        add(chip, 'i').style.background = 'var(--sev-' + color + ')';
      }
      chip.appendChild(document.createTextNode(L[prefix + '_chip_' + level] || level));
      const count = add(chip, 'span', 'c');
      count.id = (counterKey ? counterKey + '-' : '') + 'c-' + level;
      counters.set(level, count);
      chip.classList.toggle('on', level === selected);
      chip.setAttribute('aria-pressed', String(level === selected));
      chip.onclick = () => {
        selected = level;
        buttons.forEach(button => {
          button.classList.toggle('on', button === chip);
          button.setAttribute('aria-pressed', String(button === chip));
        });
        refresh();
      };
      return chip;
    });
    function update(next) {
      rows = next;
      index = null;
      const weights = Object.create(null);
      weights.all = 0;
      rows.forEach(row => {
        const level = levelOf(row);
        const n = options.weight ? options.weight(row) : 1;
        weights.all += n;
        weights[level] = (weights[level] || 0) + n;
      });
      counters.forEach((counter, level) => { counter.textContent = weights[level] || 0; });
      refresh();
    }
    input.oninput = refresh;
    update(rows);
    return update;
  }

  // Each page creates just the visible rows. Filtering never builds hidden DOM trees.
  function pages(parent, control, rows, render, size = 20) {
    let count = 0;
    function appendUntil(end) {
      while (count < end) render(parent, rows[count++]);
    }
    appendUntil(Math.min(size, rows.length));
    if (count === rows.length) return;
    const more = add(control, 'button', 'more');
    more.type = 'button';
    function update() {
      const next = Math.min(size, rows.length - count);
      more.textContent = L.show_more.replace('{N}', next).replace('{LEFT}', rows.length - count);
      if (!next) more.remove();
    }
    more.onclick = () => {
      appendUntil(Math.min(count + size, rows.length));
      update();
    };
    // Expand the current selection for printing, then restore the screen state.
    more.expandForPrint = () => {
      const before = count;
      appendUntil(rows.length);
      return () => {
        while (count > before) {
          parent.lastElementChild.remove();
          count--;
        }
      };
    };
    update();
  }

  let restore = [];
  window.addEventListener('beforeprint', () => {
    if (restore.length) return;
    document.querySelectorAll('button.more').forEach(button => restore.push(button.expandForPrint()));
    document.querySelectorAll('details:not([open])').forEach(details => {
      details.open = true;
      restore.push(() => { details.open = false; });
    });
  });
  window.addEventListener('afterprint', () => {
    restore.forEach(reset => reset());
    restore = [];
  });

  function table(parent, headers, rows, renderRow, pathColumn = -1) {
    const wrap = add(parent, 'div', 'tbl-wrap');
    const grid = add(wrap, 'table', pathColumn >= 0 ? 'tbl-fixed' : '');
    if (pathColumn >= 0) {
      const cols = add(grid, 'colgroup');
      headers.forEach((name, i) => add(cols, 'col', i === pathColumn ? 'location' : ''));
    }
    const header = add(add(grid, 'thead'), 'tr');
    headers.forEach(name => { add(header, 'th', '', name).scope = 'col'; });
    pages(add(grid, 'tbody'), parent, rows, (body, row) => {
      const tr = add(body, 'tr');
      renderRow(tr, row);
      if (pathColumn >= 0) [...tr.cells].forEach((cell, index) => { cell.dataset.label = headers[index]; });
    });
  }

  function severityCell(tr, severity, label) {
    const level = severity || 'unknown';
    add(add(tr, 'td'), 'span', 'sevtag s-' + level, label || level);
  }

  function notice(body, status, text) {
    const box = add(body, 'div', 'empty');
    if (status === 'pass') icon(box, 'check');
    const fallback = {error: L.scan_error, inconclusive: L.scan_inconclusive, skip: L.scan_skipped};
    box.appendChild(document.createTextNode(text || fallback[status] || ''));
  }

  function module(id, name, subtitle, status) {
    const section = add(page, 'section', 'module');
    section.id = 'sec-' + id;
    const head = add(section, 'div', 'mhead');
    icon(add(head, 'span', 'tool-icon'), id);
    add(head, 'h2', 'ttl', name);
    if (product && id === 'dependencies' && deps.target?.name) {
      add(head, 'code', 'artifact-note', deps.target.name);
    }
    if (subtitle) add(head, 'span', 'meta', subtitle);
    if (status) badge(head, status);
    return add(section, 'div', 'mbody');
  }

  function section(id, name, subtitle, metric, render) {
    const status = statusOf(scanners[id]);
    const license = product && id === 'licenses' && assessment?.license;
    jump(id, name, !license && (assessed(status) || metric) ? metric : null);
    const body = module(id, name, subtitle, license && assessed(status) ? null : status);
    if (license) {
      const legal = add(body, 'p', 'scope-note license-review');
      add(legal, 'b', '', license.decision || 'UNKNOWN');
      add(legal, 'span', '', L['license_' + license.decision] || L.license_UNKNOWN);
    } else if (assessment) {
      if (pipelineTools.has(id)) add(body, 'p', 'scope-note', ciScope);
      else if (id === 'licenses') add(body, 'p', 'scope-note', L.license_only);
      else if (assessment.ci?.by_scanner?.[id]) {
        add(body, 'p', 'scope-note', L.ci_part.replace('{N}', assessment.ci.by_scanner[id]));
      }
      if (id === 'shellcheck' && development) {
        add(body, 'p', 'scope-note development-note', L.dev_files + ' · ' + development + '. ' + L.dev_scope);
      }
      if (releaseArtifact && status !== 'skip' &&
          (id === 'virustotal' || id === 'antivirus' || (id === 'dependencies' && !product))) {
        add(body, 'p', 'scope-note artifact-note', L['checked_' + id].replace('{FILE}', () => releaseArtifact));
      }
      if (id === 'virustotal' && imageFile?.matches_artifact === false && status !== 'skip') {
        add(body, 'p', 'scope-note vt-scope', L.vt_file_scope.replace('{PATH}', () => imageFile.path));
      }
    }
    if (id === 'virustotal' && !releaseArtifact && vt.archive_sha256 && status !== 'skip' &&
        typeof vt.upload_attempted === 'boolean') {
      add(body, 'p', 'scope-note vt-transfer', vt.upload_attempted ? L.vt_transfer : L.vt_lookup);
    }
    const reason = (scanners[id] || {}).reason;
    if (['no_dockerfiles','archive_too_large','hash_not_found','vt_timeout','vt_tls','vt_identity','vt_pending'].includes(reason)) {
      notice(body, status, L[reason]);
    } else {
      render(body, status);
    }
    if (id === 'virustotal' && vt.archive_sha256 && !assessed(status)) {
      const digest = add(body, 'p', 'mono-cell', 'SHA-256 · ');
      if (reason === 'vt_pending' && /^[a-f0-9]{64}$/i.test(vt.archive_sha256)) {
        link(digest, vt.archive_sha256, 'https://www.virustotal.com/gui/file/' + vt.archive_sha256);
      } else {
        digest.append(vt.archive_sha256);
      }
    }
    if (id === 'semgrep' && semgrep.exceptions?.length) renderExceptions(body, semgrep.exceptions);
    if (id === 'semgrep' && semgrep.audit && (rules.length || audits.length || semgrep.exceptions?.length)) {
      const editor = add(body, 'details', 'policy-editor');
      editor.id = 'sem-policy';
      add(editor, 'summary', '', L.sem_edit);
      // Avoid creating an option per location on load or when opening details for print.
      editor.ontoggle = () => {
        if (!editor.open || restore.length) return;
        editor.ontoggle = null;
        editExceptions(editor);
      };
    }
  }

  function renderComparison(diff) {
    const body = module('diff', L.diff_title);
    const labels = {cve: 'CVE', ...(diff.sbom ? {sbom: 'SBOM · Syft'} : {}),
      semgrep: semgrep.audit ? 'Semgrep · Security' : 'Semgrep',
      hadolint: 'Hadolint', virustotal: 'VirusTotal'};
    Object.keys(labels).forEach(key => {
      const current = diff[key];
      const row = add(body, 'div', 'diff-row');
      row.dataset.comparison = key;
      add(row, 'strong', '', labels[key]);
      if (!current || !current.available) {
        add(row, 'span', '', L.diff_unavailable);
      } else if (key === 'virustotal') {
        add(row, 'span', '', L.vt_stat_malicious + ' · ' + current.previous + ' → ' + current.current);
      } else {
        for (const kind of ['new', 'closed', 'persistent']) {
          const values = current[kind] || [];
          const label = L[(key === 'sbom' ? 'sbom_' : 'diff_') + kind] + ' · ' + values.length;
          if (!values.length) {
            add(row, 'span', '', label);
            continue;
          }
          const details = add(row, 'details');
          add(details, 'summary', '', label);
          const items = add(details, 'ul');
          pages(items, details, values, (list, value) => add(list, 'li', '', value));
        }
      }
    });
  }

  function renderSuppressed(rows) {
    const body = module('suppressed', L.suppressed_title, rows.length);
    table(body, [L.suppressed_id, L.suppressed_detail, L.suppressed_reason], rows, (tr, row) => {
      add(tr, 'td', 'mono-cell', row.id);
      const detail = add(tr, 'td');
      if (row.path) locationLink(detail, row.path, row.line);
      else detail.textContent = row.detail || [row.pkg, row.version].filter(Boolean).join(' ') || '—';
      const cause = add(tr, 'td');
      if (row.suppressed_by === 'semgrep_exceptions') exceptionInfo(cause, row);
      else add(cause, 'span', 'mono-cell', row.suppressed_by);
    });
  }

  function exceptionInfo(parent, row) {
    add(parent, 'div', '', row.reason);
    add(parent, 'div', 'exception-meta', row.owner + ' · ' + L.sem_expires + ' ' + row.expires);
  }

  function renderExceptions(body, rows) {
    const details = add(body, 'details', 'exceptions');
    const summary = add(details, 'summary', '', L.sem_exceptions + ' · ' + rows.length);
    for (const key of ['active', 'expired', 'unused']) {
      const n = rows.filter(row => row.status === key).length;
      if (n) add(summary, 'span', 'ex-' + key, L['sem_' + key] + ' ' + n);
    }
    table(details, [L.dep_secrets_rule, L.sem_state, L.sem_match_count, L.sem_reason], rows, (tr, row) => {
      const rule = add(tr, 'td', 'mono-cell', row.rule);
      locationLink(add(rule, 'div'), row.path, row.line);
      add(tr, 'td', 'ex-' + row.status, L['sem_exception_' + row.status] || row.status);
      add(tr, 'td', '', row.matches ?? 0).dataset.label = L.sem_match_count;
      exceptionInfo(add(tr, 'td'), row);
    });
  }

  function editExceptions(editor) {
    const scopes = new Map(), draft = new Map();
    function register(rule, path, line) {
      const key = JSON.stringify([rule, path, line]);
      if (!scopes.has(key)) scopes.set(key, {rule, path, line});
      return key;
    }
    for (const group of [...rules, ...audits]) {
      for (const loc of group.locations) register(group.check_id, loc.path, loc.line);
    }
    // Copy only the six policy fields. The scan model and its verdict stay immutable.
    for (const {rule, path, line, owner, reason, expires} of semgrep.exceptions || []) {
      draft.set(register(rule, path, line), {rule, path, line, owner, reason, expires});
    }
    add(editor, 'p', '', L.sem_draft_note);
    const form = add(editor, 'form', 'policy-form');
    form.autocomplete = 'off';
    function field(name, label, type) {
      const wrapper = add(form, 'label', 'field-' + name, label);
      const input = add(wrapper, type === 'select' ? 'select' : 'input');
      input.id = 'sem-exception-' + name;
      input.required = true;
      if (type !== 'select') input.type = type;
      return input;
    }
    const select = field('target', L.sem_scope, 'select');
    const selected = add(form, 'div', 'scope-info');
    const owner = field('owner', L.sem_owner, 'text');
    const expires = field('expires', L.sem_until, 'date');
    expires.max = '9999-12-31';
    const reason = field('reason', L.sem_justification, 'text');
    const bar = add(form, 'div', 'draft-actions');
    const save = add(bar, 'button', 'control');
    save.id = 'sem-exception-save';
    save.type = 'submit';
    const remove = add(bar, 'button', 'control', L.sem_revoke);
    remove.id = 'sem-exception-remove';
    remove.type = 'button';
    const feedback = add(bar, 'span', 'draft-count');
    feedback.setAttribute('role', 'status');
    const exportButton = control(bar, L.sem_export, 'download', () => {
      const policy = {repository: target.name, semgrep_exceptions: [...draft.values()]};
      downloadJSON('semgrep-exceptions.json', JSON.stringify(policy, null, 2) + '\n');
    }, 'export-policy');
    exportButton.id = 'sem-exception-download';
    const label = key => {
      const row = scopes.get(key);
      return (draft.has(key) ? '✓ ' : '') + row.path + ':' + row.line + ' · ' + row.rule.split('.').pop();
    };
    for (const key of scopes.keys()) add(select, 'option', '', label(key)).value = key;
    function load() {
      const key = select.value, row = draft.get(key);
      select.selectedOptions[0].textContent = label(key);
      const {rule, path, line} = scopes.get(key);
      selected.textContent = rule;
      select.title = path + ':' + line;
      const valid = /^[A-Za-z0-9_.-]+$/.test(rule) && Number.isSafeInteger(line) && line > 0 &&
        path.trim() && !/[\\\p{Cc}]/u.test(path) && path.split('/').every(part => !['', '.', '..'].includes(part));
      select.setCustomValidity(valid ? '' : L.sem_invalid_scope);
      owner.value = row?.owner || '';
      expires.value = row?.expires || '';
      reason.value = row?.reason || '';
      owner.setCustomValidity('');
      expires.setCustomValidity('');
      reason.setCustomValidity('');
      save.textContent = row ? L.sem_update : L.sem_add;
      remove.disabled = !row;
      exportButton.disabled = false;
      feedback.textContent = L.sem_draft_count.replace('{N}', draft.size);
    }
    select.onchange = load;
    for (const input of [owner, reason, expires]) {
      input.oninput = () => {
        input.setCustomValidity(input.value.trim() && !/\p{Cc}/u.test(input.value) ? '' : L.sem_nonblank);
        exportButton.disabled = true;
        feedback.textContent = L.sem_unsaved;
      };
    }
    form.onsubmit = event => {
      event.preventDefault();
      draft.set(select.value, {...scopes.get(select.value), owner: owner.value.trim(),
        reason: reason.value.trim(), expires: expires.value});
      load();
    };
    remove.onclick = () => {
      draft.delete(select.value);
      load();
    };
    load();
  }

  function renderBaseline(body) {
    const box = add(body, 'div', 'baseline' + (baseline.available ? '' : ' warn-banner'));
    const info = add(box, 'div');
    const ref = add(info, 'div', 'base-ref');
    icon(ref, 'diff');
    add(ref, 'strong', '', L.sem_base);
    const sha = baseline.commit;
    if (baseline.ref && baseline.ref !== sha) add(ref, 'span', 'mono-cell', baseline.ref);
    if (sha) {
      const short = sha.slice(0, 8);
      const label = webPath ? link(ref, short, commitURL(sha), 'ln') : add(ref, 'span', 'ln', short);
      label.title = sha;
    }
    if (!baseline.available) {
      const help = L['sem_error_' + baseline.reason] || L.sem_unavailable;
      add(info, 'div', 'base-note', help + (baseline.reason ? ' (' + baseline.reason + ')' : ''));
      return;
    }
    if (baseline.files_scanned === 0) {
      add(info, 'div', 'base-note no-changed-targets', L.sem_no_targets);
    } else {
      if (baseline.files_scanned != null) add(ref, 'span', 'base-note', L.sem_changed + ' · ' + baseline.files_scanned);
    }
    add(info, 'div', 'base-note', L.diff_new + ' · Security ' + baseline.new_count + ' · Audit ' + baseline.audit_count);
    if (!rules.length && !audits.length) return;
    const toggle = add(box, 'label', 'only-new');
    const checkbox = add(toggle, 'input');
    checkbox.type = 'checkbox';
    checkbox.id = 'sem-new-only';
    checkbox.setAttribute('aria-controls', 'semgrep-list');
    toggle.append(L.sem_new_only);
    return checkbox;
  }

  function renderSemgrep(body, status) {
    const toggle = baseline ? renderBaseline(body) : null;
    if (semgrep.reason === 'untrusted_ignore') {
      add(body, 'div', 'warn-banner', L.sem_untrusted_ignore);
      return;
    }
    const retry = semgrep.workflow_retry;
    if (retry?.files?.length) {
      const box = add(body, 'div', 'empty workflow-retry');
      icon(box, 'check');
      box.append(L.sem_retry.replace('{N}', retry.resolved_warnings));
      const paths = add(box, 'div', 'diagnostics');
      pages(paths, box, retry.files, (list, file) => {
        const row = add(list, 'div');
        locationLink(row, file.path, file.lines[0]);
        if (file.lines.length > 1) row.append(', ' + file.lines.slice(1).join(', '));
      }, 5);
    }
    if (semgrep.errors) {
      const message = semgrep.errors === semgrep.parse_warnings ? L.sem_partial : L.sem_errors;
      const notice = add(body, 'div', 'warn-banner', message.replace('{N}', semgrep.errors));
      if (semgrep.diagnostics?.length) {
        const diagnostics = add(notice, 'div', 'diagnostics');
        pages(diagnostics, notice, semgrep.diagnostics, (list, row) => {
          const item = add(list, 'div', '', row.kind + ' × ' + row.count + ' ');
          if (row.file) locationLink(add(item, 'span'), row.file);
        }, 5);
      }
      if (!rules.length && !audits.length) return;
    }
    if (!rules.length && !audits.length) {
      if (semgrep.reason === 'no_targets') return notice(body, status, L.no_targets);
      return notice(body, status, assessed(status) ? L.sem_no_findings : null);
    }
    const all = [...rules, ...audits.map(group => ({...group, category: 'audit'}))];
    const plurals = new Intl.PluralRules(L.lang);
    const update = filters(body, {
      prefix: 'sem', id: 'semgrep-list', rows: all, levels: ['critical', 'high', 'medium', 'low'],
      empty: L.sem_no_new,
      levelOf: group => group.severity,
      weight: group => group.count,
      search: group => [group.check_id, group.rule, group.message, ...group.locations.map(loc => loc.path)].join(' '),
      render(list, matches) {
        for (const kind of ['security', 'audit']) {
          const subset = matches.filter(group => (group.category || 'security') === kind);
          if (!subset.length) continue;
          const block = add(list, 'div', 'sem-category ' + kind);
          const n = subset.reduce((sum, item) => sum + item.count, 0);
          const heading = add(block, 'h3', '', kind === 'audit' ? 'Audit' : 'Security');
          add(heading, 'b', '', n);
          add(heading, 'span', '', kind === 'security' && assessment ? L.product_sem : L['sem_' + kind + '_hint']);
          subset.forEach(group => renderRule(block, group));
        }
      }
    });
    if (toggle) {
      toggle.onchange = () => update(toggle.checked ? all.map(group => {
        const locations = group.locations.filter(loc => loc.is_new);
        return {...group, locations, count: locations.length};
      }).filter(group => group.count) : all);
    }
    function renderRule(list, group) {
      const details = add(list, 'details', 'fg');
      const header = add(details, 'summary');
      icon(add(header, 'span', 'caret'), 'arrow');
      add(header, 'span', 'sevtag s-' + group.severity, group.severity);
      add(header, 'span', 'rule', group.rule).title = group.check_id;
      const places = L['place_' + plurals.select(group.count)] || L.place_many;
      if (assessment && group.locations.every(loc => loc.ci_only)) ciLabel(header.querySelector('.rule'));
      add(header, 'span', 'cnt', group.count + ' ' + places);
      const content = add(details, 'div', 'fg-body');
      const info = add(content, 'div', 'rule-meta');
      for (const key of ['confidence', 'likelihood', 'impact']) {
        const item = add(info, 'span', '', L['sem_' + key] + ' ');
        add(item, 'strong', '', group[key] || L.unknown);
      }
      add(content, 'div', 'fg-msg', group.message);
      if (!environment.offline && environment.rules?.source !== 'local') {
        link(content, L.sem_docs_link + group.check_id, 'https://semgrep.dev/r/' + encodePath(group.check_id), 'fg-doc');
      } else {
        add(content, 'div', 'mono-cell', group.check_id);
      }
      const locations = add(content, 'ul', 'loclist');
      pages(locations, content, group.locations, (ul, loc) => {
        const item = add(ul, 'li');
        locationLink(item, loc.path, loc.line);
        if (assessment && loc.ci_only) ciLabel(item);
        if (baseline?.available && loc.is_new) add(item, 'span', 'new-tag', L.sem_new);
      }, 5);
    }
  }

  const percent = new Intl.NumberFormat(L.lang, {style: 'percent', maximumFractionDigits: 2});
  function percentage(value) {
    if (!Number.isFinite(value)) return L.unknown;
    return value > 0 && value < 0.0001 ? '<' + percent.format(0.0001) : percent.format(value);
  }

  function vulnerabilityRow(tr, item) {
    const level = add(tr, 'td');
    if (assessment && item.ci_only) ciLabel(level);
    const priority = priorities.includes(item.priority) ? item.priority : 'unknown';
    add(level, 'strong', 'priority p-' + priority, L['priority_' + priority] || L.unknown).dataset.label = L.dep_priority;
    add(level, 'span', 'sevtag s-' + item.severity, item.severity);
    if (Number.isFinite(item.cvss)) add(level, 'div', 'cvss', 'CVSS ' + item.cvss.toFixed(1));
    const pkg = add(tr, 'td');
    add(pkg, 'div', 'package-version', item.pkg + (item.version ? '@' + item.version : ''));
    const idCell = add(pkg, 'div', 'mono-cell');
    const id = item.id || '';
    if (/^CVE-\d{4}-\d+$/.test(id)) link(idCell, id, 'https://nvd.nist.gov/vuln/detail/' + id);
    else if (/^GHSA-[a-z0-9-]+$/i.test(id)) link(idCell, id, 'https://github.com/advisories/' + id);
    else idCell.textContent = id;
    if (item.source) add(idCell, 'span', 'src-pill', ' · ' + item.source);
    if (item.is_new) add(idCell, 'span', 'new-tag', L.sem_new);
    vexLabel(pkg, releaseArtifact ? 'artifact' : 'source', id);
    if (item.title) add(pkg, 'p', 'issue-title', item.title);

    const exploit = add(tr, 'td', 'signals');
    const epss = add(exploit, 'div', 'epss', 'EPSS ');
    add(epss, 'strong', '', percentage(item.epss));
    const kev = add(exploit, 'div', 'kev', 'KEV ');
    const listed = item.kev === true ? L.kev_yes : item.kev === false ? L.kev_no : L.unknown;
    add(kev, 'strong', item.kev ? 'p-urgent' : '', listed);
    if (item.epss_date || Number.isFinite(item.epss_percentile) || Number.isFinite(item.risk)) {
      const details = add(exploit, 'details');
      add(details, 'summary', '', L.dep_details);
      if (item.epss_date) add(details, 'div', '', 'EPSS · ' + item.epss_date);
      if (Number.isFinite(item.epss_percentile)) {
        add(details, 'div', '', L.percentile + ' · ' + percentage(item.epss_percentile));
      }
      if (Number.isFinite(item.risk)) add(details, 'div', '', 'Grype Risk · ' + item.risk.toFixed(2));
    }

    const action = add(tr, 'td', 'remediation');
    const step = item.version_uncertain ? 'verify' : item.fixed ? 'upgrade' : 'mitigate';
    add(action, 'strong', 'step-' + step, L['dep_step_' + step]);
    if (item.fixed) add(action, 'div', 'fix-cell', L.dep_th_fixed + ' · ' + item.fixed);
    else add(action, 'div', 'no-fix', item.fix_state === 'wont-fix' ? L.dep_wont_fix : L.dep_fix_unknown);
    add(action, 'p', '', L['dep_action_' + step]);
  }

  function findPackage(kind, name) {
    const container = document.getElementById(kind === 'image' ? 'sec-image' : 'sec-dependencies');
    const controls = container.querySelector('.queue-controls');
    const input = container.querySelector('.toolbar input');
    if (!input) return;
    if (controls) {
      controls.querySelectorAll('select').forEach(select => { select.value = ''; });
      controls.dispatchEvent(new Event('change'));
    }
    input.value = name;
    container.querySelector('.toolbar .chip').click();
    input.focus({preventScroll:true});
    const top = window.scrollY + input.getBoundingClientRect().top - header.offsetHeight - 24;
    window.scrollTo({top});
  }

  function vulnerabilityQueue(body, bySeverity) {
    const rank = level => priorities.includes(level) ? priorities.indexOf(level) : priorities.length;
    const rows = vulns.slice().sort((a, b) => {
      return (assessment && Number(a.ci_only === true) - Number(b.ci_only === true))
        || rank(a.priority) - rank(b.priority) || Number(b.kev === true) - Number(a.kev === true)
        || (b.epss ?? -1) - (a.epss ?? -1) || bySeverity(a, b);
    });
    const head = add(body, 'div', 'queue-head');
    add(head, 'h3', '', L.dep_queue + ' · ' + rows.length);
    const details = add(head, 'details');
    add(details, 'summary', '', L.dep_priority_help);
    add(details, 'p', '', L.dep_priority_policy);
    add(details, 'p', '', L.dep_signals_help);

    const controls = add(body, 'div', 'queue-controls');
    const predicates = [];
    function selector(key, options) {
      const label = add(controls, 'label', '', L['dep_' + key]);
      const select = add(label, 'select');
      select.id = 'dep-' + key;
      select.setAttribute('aria-controls', 'deps-list');
      add(select, 'option', '', L.dep_chip_all + ' · ' + rows.length).value = '';
      for (const [value, matches] of Object.entries(options)) {
        const n = rows.filter(matches).length;
        if (n || key === 'source') {
          const option = add(select, 'option', '', L[key + '_' + value] + ' · ' + n);
          option.value = value;
          option.disabled = !n;
        }
      }
      select.disabled = select.length === 1;
      predicates.push(row => !select.value || options[select.value](row));
    }
    if (assessment && rows.some(row => row.ci_only)) {
      selector('scope', {product:row => !row.ci_only, ci:row => row.ci_only});
    }
    if (deps.deduplication?.compared && new Set(rows.map(row => row.source)).size > 1) {
      selector('source', {
        both: row => row.source === 'Trivy + Grype',
        trivy: row => row.source === 'Trivy',
        grype: row => row.source === 'Grype'
      });
    }
    selector('priority', Object.fromEntries(priorities.map(p => [p, row => row.priority === p])));
    selector('signal', signals);
    const columns = [L.dep_priority, L.dep_th_pkg + ' / ' + L.dep_th_cve, L.dep_exploit, L.dep_action];
    const update = filters(body, {
      prefix: 'dep', id: 'deps-list', rows, levels: ranked, levelOf: item => item.severity,
      empty: L.dep_filter_empty,
      search: item => [item.id, item.pkg, item.version, item.title, item.fixed, item.source].join(' '),
      render: (list, matches) => table(list, columns, matches, vulnerabilityRow)
    });
    controls.onchange = () => update(rows.filter(row => predicates.every(matches => matches(row))));
  }

  function inventory(body) {
    const inputs = add(body, 'div', 'inventory');
    for (const [key, name] of [['trivy','Trivy'], ['syft','Syft'], ['grype','Grype']]) {
      const scan = scanners[key];
      if (!scan) continue;
      const row = add(inputs, 'div');
      row.dataset.tool = key;
      add(row, 'strong', '', name);
      const status = statusOf(scan);
      if (!assessed(status)) {
        badge(row, status);
        continue;
      }
      if (key === 'syft') {
        add(row, 'span', '', L.sbom_created);
      } else if (key === 'grype' && fromCatalog) {
        add(row, 'span', '', L.input_sbom);
        continue;
      } else {
        add(row, 'span', '', scan.input === 'artifact' ? L.input_artifact : L.input_source);
      }
      const count = scan.product_packages ?? scan.packages;
      if (Number.isInteger(count) && scan.package_source !== 'match_proxy') {
        add(row, 'span', '', L.packages + ' · ' + count);
      }
    }
    const merge = deps.deduplication;
    if (!merge || merge.unique == null) return;
    const summary = add(body, 'div', 'deduplication');
    if (!merge.compared) {
      const name = assessed(statusOf(scanners.trivy)) ? 'Trivy' : 'Grype';
      add(summary, 'strong', '', name + ' · ' + L.dep_unique + ' · ' + merge.unique);
      add(summary, 'p', '', L.dep_single);
      return;
    }
    add(summary, 'h3', '', L.dep_dedup);
    const formula = add(summary, 'div', 'formula');
    for (const [operator, name, n] of [
      ['', 'Trivy', deps.sources.trivy], ['+', 'Grype', deps.sources.grype],
      ['−', L.dep_common, merge.overlap], ['=', L.dep_unique, merge.unique]
    ]) {
      if (operator) add(formula, 'span', '', operator);
      const term = add(formula, 'div');
      add(term, 'span', '', name);
      add(term, 'strong', '', n);
    }
    const ids = new Set(vulns.map(row => row.id.trim().toUpperCase()));
    add(summary, 'p', 'merge-key', ids.size ? L.dep_distinct.replace('{N}', merge.unique)
      .replace('{IDS}', ids.size) : L.dep_merge_key);
  }

  function legacyInputs(body) {
    const engines = add(body, 'div', 'engines');
    for (const [id, label] of [['trivy', 'Trivy'], ['grype', 'Grype'], ['syft', 'Syft']]) {
      const item = add(engines, 'span');
      add(item, 'strong', '', label);
      const status = statusOf(scanners[id]);
      if (id === 'syft' && status === 'pass') add(item, 'span', 'badge b-inventory', L.sbom_created);
      else badge(item, status);
    }
    if (assessment) {
      const inventory = ['trivy','syft'].filter(id => Number.isInteger(scanners[id]?.product_packages));
      if (inventory.length) {
        const rows = inventory.map(id => {
          const scan = scanners[id];
          return (id === 'syft' ? 'Syft' : 'Trivy') + ' ' + scan.product_packages + ' / ' + scan.packages;
        });
        add(body, 'p', 'scope-note inventory', L.package_scope + ' · ' + rows.join(' · '));
      }
    }
    if (deps.sources && assessed(statusOf(scanners.trivy)) && assessed(statusOf(scanners.grype))) {
      const src = deps.sources;
      add(body, 'div', 'src-summary', L.dep_sources_summary
        .replace('{TRIVY}', src.trivy).replace('{GRYPE}', src.grype)
        .replace('{BOTH}', src.both).replace('{UNIQUE}', src.merged));
    }
  }

  function renderDependencies(body, status) {
    if (product) inventory(body);
    else legacyInputs(body);
    if (deps.warning === 'manifests-present-zero-packages') {
      const warning = add(body, 'div', 'warn-banner');
      warning.id = 'deps-warn-banner';
      const text = add(warning, 'div');
      add(text, 'div', 'whead', L.dep_warn_head);
      add(text, 'div', 'wbody', L.dep_warn_body);
    } else if (!assessed(status)) {
      notice(body, status);
    }
    const rank = {critical: 4, high: 3, medium: 2, low: 1};
    function bySeverity(a, b) { return (rank[b.severity] || 0) - (rank[a.severity] || 0); }
    if (secrets.length) {
      const block = add(body, 'div', 'finding-group');
      block.id = 'deps-secrets-block';
      add(block, 'h3', '', L.dep_secrets_title + ' · ' + secrets.length);
      const header = [L.dep_th_sev, L.dep_secrets_type, L.dep_secrets_rule, L.dep_secrets_loc];
      table(block, header, secrets.slice().sort(bySeverity), (tr, item) => {
        severityCell(tr, item.severity);
        if (assessment && item.ci_only) ciLabel(tr.cells[0]);
        add(tr, 'td', '', item.category || item.rule);
        add(tr, 'td', 'mono-cell', item.rule);
        locationLink(add(tr, 'td', 'mono-cell path-cell'), item.file, item.line);
      }, 3);
    }
    if (configs.length) {
      const block = add(body, 'div', 'finding-group');
      block.id = 'deps-misconfigurations';
      add(block, 'h3', '', L.dep_config_title + ' · ' + configs.length);
      const header = [L.dep_th_sev, L.dep_secrets_rule, L.hado_th_msg, L.dep_secrets_loc];
      table(block, header, configs.slice().sort(bySeverity), (tr, item) => {
        severityCell(tr, item.severity);
        if (assessment && item.ci_only) ciLabel(tr.cells[0]);
        add(tr, 'td', 'mono-cell', item.id);
        add(tr, 'td', '', item.title);
        locationLink(add(tr, 'td', 'mono-cell path-cell'), item.file, item.line);
      }, 3);
    }
    if (!vulns.length) {
      if (assessed(status) && !deps.warning && !product) notice(body, status, L.dep_no_cve);
      return;
    }
    vulnerabilityQueue(body, bySeverity);
  }

  function renderHadolint(body, status) {
    if (!dockerIssues.length) return notice(body, status, assessed(status) ? L.hado_no_findings : null);
    const columns = [L.hado_th_level, L.hado_th_rule, L.hado_th_loc, L.hado_th_msg];
    filters(body, {
      prefix: 'hado', id: 'hado-list', rows: dockerIssues, levels: ['error', 'warning', 'info'],
      levelOf: item => ['error', 'warning'].includes(item.level) ? item.level : 'info',
      search: item => [item.rule, item.file, item.msg].join(' '),
      render: (list, matches) => table(list, columns, matches, (tr, item) => {
        const severity = {error: 'high', warning: 'medium'}[item.level] || 'unrated';
        severityCell(tr, severity, item.level || 'info');
        if (assessment && item.ci_only) ciLabel(tr.cells[0]);
        const cell = add(tr, 'td', 'mono-cell');
        const wiki = /^DL/i.test(item.rule) ? 'https://github.com/hadolint/hadolint/wiki/'
          : /^SC/i.test(item.rule) ? 'https://www.shellcheck.net/wiki/' : '';
        if (wiki) link(cell, item.rule, wiki + encodeURIComponent(item.rule));
        else cell.textContent = item.rule;
        locationLink(add(tr, 'td', 'mono-cell path-cell'), item.file || 'Dockerfile', item.line);
        add(tr, 'td', '', item.msg);
      }, 2)
    });
  }

  function renderVT(body, status) {
    if (!assessed(status)) return notice(body, status, L['vt_' + vt.reason]);
    const grid = add(body, 'div', 'vtgrid');
    for (const key of ['sha256', 'md5', 'sha1', 'type', 'size', 'name']) {
      const field = {type: 'filetype', size: 'filesize'}[key] || key;
      const item = add(grid, 'div', 'vtitem');
      add(item, 'div', 'k', L['vt_grid_' + key]);
      const value = vt[field] || (key === 'sha256' && vt.archive_sha256);
      const content = add(item, 'div', 'v');
      if (key === 'sha256' && /^[a-f0-9]{64}$/i.test(value)) {
        link(content, value, 'https://www.virustotal.com/gui/file/' + value);
      } else {
        content.textContent = value || '—';
      }
    }
    const stats = add(body, 'div', 'vtstat');
    const classes = {malicious: 't-fail', suspicious: 't-warn', harmless: 't-pass', undetected: '', unsupported: '', other: ''};
    const values = {...vt, other: vt.evaluated != null ? vt.engines - vt.evaluated - (vt.unsupported || 0) : null};
    for (const key of Object.keys(classes)) {
      const stat = add(stats, 'div', 'x');
      add(stat, 'b', classes[key], values[key] ?? '—');
      add(stat, 'span', '', L['vt_stat_' + key]);
    }
    if (vt.malicious === 0) notice(body, status, L.vt_clean.replace('{N}', vt.evaluated ?? vt.engines));
    else add(body, 'div', 'warn-banner', L.vt_caption + ' · ' + vt.malicious + ' / ' + (vt.evaluated ?? vt.engines));
  }

  function renderImageGroups(body, rows) {
    const sources = environment.image_signals;
    if (sources) {
      const dates = [['KEV', sources.kev_date], ['EPSS', sources.epss_date]]
        .filter(([,date]) => date).map(([name,date]) => name + ' · ' + date);
      if (dates.length) add(body, 'p', 'scope-note signal-dates', dates.join(' / '));
    }
    filters(body, {
      prefix: 'sem', key: 'image', id: 'image-list', rows, placeholder: L.image_search,
      levels: [...ranked, 'info'].filter(level => rows.some(row => row.severity === level)),
      levelOf: row => row.severity,
      search: row => [row.id, ...row.occurrences.map(item =>
        [item.id, item.pkg, item.path, item.message, item.severity].join(' '))].join(' '),
      render: (list, matches) => table(list, [L.dep_th_sev, L.image_advisory, L.image_versions], matches, (tr, row) => {
        severityCell(tr, row.severity);
        const id = add(tr, 'td', 'mono-cell advisory-id');
        if (/^CVE-\d{4}-\d+$/.test(row.id)) link(id, row.id, 'https://nvd.nist.gov/vuln/detail/' + row.id);
        else id.textContent = row.id;
        vexLabel(id, 'image', row.id);
        if (typeof row.kev === 'boolean') {
          add(id, 'div', 'kev image-kev' + (row.kev ? ' p-urgent' : ''), 'KEV · ' + (row.kev ? L.kev_yes : L.kev_no));
        }
        if (Number.isFinite(row.epss)) {
          const signal = add(id, 'div', 'epss image-epss', 'EPSS · ' + percentage(row.epss));
          if (Number.isFinite(row.epss_percentile)) {
            add(signal, 'small', '', L.percentile + ' · ' + percentage(row.epss_percentile));
          }
          if (row.epss_date && row.epss_date !== sources?.epss_date) add(signal, 'small', '', row.epss_date);
        }
        const cells = add(tr, 'td', 'package-matches');
        const paths = new Set(row.occurrences.map(item => item.path));
        if (paths.size === 1 && row.occurrences[0].path) add(id, 'small', '', row.occurrences[0].path);
        const items = add(cells, 'ul');
        for (const item of row.occurrences) {
          const entry = add(items, 'li');
          add(entry, 'span', 'package-message', item.message);
          if (item.severity !== row.severity) add(entry, 'span', 'sevtag s-' + item.severity, item.severity);
          if (paths.size > 1 && item.path) add(entry, 'small', '', item.path);
        }
      }, 1)
    });
  }

  function renderExtra(key, body, status) {
    const scan = scanners[key];
    if (product && key === 'image' && assessed(status)) add(body, 'p', 'scope-note image-scope', L.image_scope);
    const scope = extraScope(key);
    const grouped = key === 'image' && Number.isInteger(scan.occurrence_count);
    if ((scope || (grouped && assessed(status))) && !(product && key === 'licenses')) {
      const summary = add(body, 'p', 'extra-scope');
      const metrics = scope ? [scope] : [];
      if (grouped) {
        metrics.push([L.image_ids, scan.count], [L.image_occurrences, scan.occurrence_count]);
      } else {
        metrics.push([L.findings, scan.count]);
        if (key === 'image' && Number.isInteger(scan.advisories)) metrics.push([L.image_advisories, scan.advisories]);
      }
      for (const [label, value] of metrics) {
        if (value != null) add(add(summary, 'span', '', label + ' · '), 'strong', '', value);
      }
    }
    if (grouped && imageOverlap) {
      const summary = add(body, 'div', 'deduplication image-overlap');
      add(summary, 'h3', '', L.image_risk_title);
      add(summary, 'p', '', L.image_shared.replace('{N}', imageOverlap.matched_occurrences));
      const counts = add(summary, 'div', 'overlap-counts');
      for (const [label, n] of [[L.image_already, imageOverlap.excluded_advisories],
                                [L.image_additional, imageOverlap.additional_advisories]]) {
        add(add(counts, 'span', '', label + ' '), 'strong', '', n);
      }
    }
    if (key === 'image' && (scan.archive_sha256 || scan.image_id || scan.revision)) {
      const hashes = add(body, product ? 'details' : 'div', 'image-ids');
      if (product) add(hashes, 'summary', '', L.image_identifiers);
      if (/^[a-f0-9]{40}$/i.test(scan.revision)) {
        const revision = add(hashes, 'p', 'image-revision', L.image_revision + ' · ');
        // Only a matching revision can be safely tied to the scanned repository.
        if (webPath && scan.revision === target.commit) link(revision, scan.revision, commitURL(scan.revision));
        else revision.append(scan.revision);
      }
      if (scan.image_id) add(hashes, 'p', 'image-id', L.image_id + ' · ' + scan.image_id);
      if (scan.archive_sha256) add(hashes, 'p', 'archive-hash', L.image_archive + ' · SHA-256 · ' + scan.archive_sha256);
      if (imageFile?.sha256) {
        add(hashes, 'p', 'image-file-hash', imageFile.path + ' · SHA-256 · ' + imageFile.sha256);
        if (imageFile.matches_artifact === false) add(body, 'p', 'scope-note', L.file_difference);
      }
    }
    if (!assessed(status)) return notice(body, status, L['extra_' + scan.reason]);
    if (grouped && scan.count) add(body, 'p', 'image-policy', L.image_policy);
    if (scan.reason === 'stale_database') add(body, 'div', 'warn-banner', L.extra_stale_database);
    function source(parent, row) {
      // Historical findings belong to the original commit. Image paths are not repository files.
      const ref = key === 'image' ? null : key === 'gitleaks' ? row.commit || null : undefined;
      locationLink(parent, row.path, row.line, ref);
    }
    if (scan.duplicates?.length) {
      const group = add(body, 'details', 'duplicates');
      add(group, 'summary', '', L.extra_duplicates + ' · ' + scan.duplicates.length);
      if (report.policy?.overlap === 'strongest-v1') {
        add(group, 'p', 'overlap-policy', assessment && pipelineTools.has(key) ? L.ci_overlap : L.extra_overlap);
      }
      const items = add(group, 'ul');
      pages(items, group, scan.duplicates, (list, row) => {
        const entry = add(list, 'li', '', row.id + ' · ');
        source(add(entry, 'span'), row);
        const origin = {trivy: 'Trivy', semgrep: 'Semgrep'}[row.also_reported_by];
        const label = origin || row.also_reported_by;
        if (row.severity && row.primary_severity) {
          add(entry, 'strong', '', ' · ' + row.severity.toUpperCase() + ' / ' + label + ' ' + row.primary_severity.toUpperCase());
        } else add(entry, 'strong', '', ' · ' + label);
      }, 5);
    }
    const rows = scan.findings || [];
    if (!rows.length) {
      if (!scan.duplicates?.length) notice(body, status, L.sem_no_findings);
      return;
    }
    if (grouped) return renderImageGroups(body, rows);
    const columns = [L.dep_th_sev, L.suppressed_id, L.dep_secrets_loc, L.hado_th_msg];
    function renderRows(list, matches) {
      table(list, columns, matches, (tr, row) => {
        severityCell(tr, row.severity);
        if (assessment && row.ci_only) ciLabel(tr.cells[0]);
        if (assessment && row.dev_only) {
          add(tr.cells[0], 'span', 'scope-tag dev-tag', L.dev_label).title = L.dev_scope;
        }
        add(tr, 'td', 'mono-cell', row.id);
        source(add(tr, 'td', 'mono-cell path-cell'), row);
        add(tr, 'td', '', row.message);
      }, 2);
    }
    if (product && key === 'licenses' && rows.length <= 5) return renderRows(body, rows);
    filters(body, {
      prefix: 'sem', key, id: key + '-list', rows,
      levels: [...ranked, 'info'].filter(level => rows.some(row => row.severity === level)),
      levelOf: row => row.severity,
      search: row => [row.id, row.path, row.message, row.commit].join(' '),
      render: renderRows
    });
  }

  if (report.diff) renderComparison(report.diff);
  if (report.suppressed && report.suppressed.length) renderSuppressed(report.suppressed);

  section('dependencies', dependencyName, product ? null : L.section_deps_meta, depTotal, renderDependencies);
  function extraSection([key, name]) {
    const meta = product && key === 'image' ? null : L['section_' + key];
    section(key, name, meta, scanners[key].count || 0, (body, status) => renderExtra(key, body, status));
  }
  const releaseCheck = ([key]) => key === 'image' || key === 'antivirus';
  extras.filter(releaseCheck).forEach(extraSection);
  section('virustotal', 'VirusTotal', releaseArtifact ? L.artifact_hash : L.section_vt_meta,
    vt.malicious || 0, renderVT);
  section('semgrep', 'Semgrep', L.section_semgrep_meta, semgrep.count || 0, renderSemgrep);
  section('hadolint', 'Hadolint', L.section_hadolint_meta, dockerIssues.length, renderHadolint);
  extras.filter(pair => !releaseCheck(pair) && !pipelineTools.has(pair[0])).forEach(extraSection);
  extras.filter(([key]) => pipelineTools.has(key)).forEach(extraSection);
  const footer = add(page, 'footer');
  const build = report.generator;
  if (build?.version) {
    const details = add(footer, 'details', 'build');
    const summary = add(details, 'summary', '', build.name + ' ' + build.version);
    if (build.base_commit) summary.append(' · ' + build.base_commit.slice(0, 8));
    if (build.base_commit) add(details, 'p', '', L.build_commit + ' · ' + build.base_commit);
    if (build.source_sha256) add(details, 'p', '', L.build_digest + ' · ' + build.source_sha256);
    add(details, 'p', '', L.schema + ' · ' + report.schema_version);
  } else add(footer, 'span', '', 'OSS Scanner   /   report.json   v' + report.schema_version);
  const top = add(footer, 'a', '', L.to_top);
  top.href = '#overview';
  icon(top, 'up');

  const anchors = [...nav.children];
  const sections = anchors.map(a => document.getElementById(a.hash.slice(1)));
  function markActive() {
    let current = 0;
    for (let i = 1; i < sections.length; i++) {
      if (sections[i].getBoundingClientRect().top <= header.offsetHeight + 70) current = i;
    }
    if (window.innerHeight + scrollY >= root.scrollHeight - 1 && scrollY > 0) current = anchors.length - 1;
    anchors.forEach((a,i) => {
      if (i === current) a.setAttribute('aria-current', 'location');
      else a.removeAttribute('aria-current');
    });
  }
  window.addEventListener('scroll', markActive, {passive:true});
  markActive();
})();
