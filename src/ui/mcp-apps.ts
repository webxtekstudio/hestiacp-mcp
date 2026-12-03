import type { McpServer } from '@modelcontextprotocol/server';

export const MCP_APP_MIME_TYPE = 'text/html;profile=mcp-app';

export const MCP_APP_URIS = {
  scorecard: 'ui://hestiacp/scorecard.html',
  hardeningAdvisor: 'ui://hestiacp/hardening-advisor.html',
  fleetMatrix: 'ui://hestiacp/fleet-matrix.html',
} as const;

export const MCP_APP_RESOURCE_COUNT = 3;

export const MCP_APP_CSP_POLICY = {
  connectDomains: [] as string[],
  resourceDomains: [] as string[],
  frameDomains: [] as string[],
  baseUriDomains: [] as string[],
} as const;

function createAppResourceMeta(): Record<string, unknown> {
  return {
    ui: {
      prefersBorder: false,
      csp: {
        connectDomains: [],
        resourceDomains: [],
        frameDomains: [],
        baseUriDomains: [],
      },
    },
  };
}

/**
 * Returns tool `_meta` pointing to a SEP-1865 `ui://` MCP App resource.
 */
export function getToolUiMeta(uri: string): Record<string, unknown> {
  return {
    ui: {
      resourceUri: uri,
    },
  };
}

const SHARED_APP_STYLES = `
:root {
  color-scheme: light dark;
  --bg-primary: var(--color-background-primary, #f8fafc);
  --bg-secondary: var(--color-background-secondary, #ffffff);
  --bg-tertiary: var(--color-background-tertiary, #f1f5f9);
  --text-primary: var(--color-text-primary, #0f172a);
  --text-secondary: var(--color-text-secondary, #475569);
  --text-muted: var(--color-text-tertiary, #64748b);
  --border-primary: var(--color-border-primary, #cbd5e1);
  --border-subtle: var(--color-border-secondary, #e2e8f0);
  --accent: #0f766e;
  --accent-soft: rgba(15, 118, 110, 0.12);
  --ok-fg: #047857;
  --ok-bg: rgba(16, 185, 129, 0.14);
  --warn-fg: #b45309;
  --warn-bg: rgba(245, 158, 11, 0.16);
  --crit-fg: #b91c1c;
  --crit-bg: rgba(239, 68, 68, 0.15);
  --info-fg: #1d4ed8;
  --info-bg: rgba(59, 130, 246, 0.14);
  --acc-fg: #6d28d9;
  --acc-bg: rgba(139, 92, 246, 0.14);
  --font-ui: var(--font-sans, system-ui, -apple-system, 'Segoe UI', sans-serif);
  --font-code: 'ui-monospace', 'SFMono-Regular', Menlo, Consolas, monospace;
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg-primary: var(--color-background-primary, #0b1120);
    --bg-secondary: var(--color-background-secondary, #111827);
    --bg-tertiary: var(--color-background-tertiary, #1e293b);
    --text-primary: var(--color-text-primary, #f1f5f9);
    --text-secondary: var(--color-text-secondary, #cbd5e1);
    --text-muted: var(--color-text-tertiary, #94a3b8);
    --border-primary: var(--color-border-primary, #334155);
    --border-subtle: var(--color-border-secondary, #1e293b);
    --accent: #2dd4bf;
    --accent-soft: rgba(45, 212, 191, 0.16);
    --ok-fg: #34d399;
    --ok-bg: rgba(16, 185, 129, 0.18);
    --warn-fg: #fbbf24;
    --warn-bg: rgba(245, 158, 11, 0.18);
    --crit-fg: #f87171;
    --crit-bg: rgba(239, 68, 68, 0.2);
    --info-fg: #60a5fa;
    --info-bg: rgba(59, 130, 246, 0.18);
    --acc-fg: #c4b5fd;
    --acc-bg: rgba(139, 92, 246, 0.2);
  }
}

:root[data-theme="dark"] {
  --bg-primary: var(--color-background-primary, #0b1120);
  --bg-secondary: var(--color-background-secondary, #111827);
  --bg-tertiary: var(--color-background-tertiary, #1e293b);
  --text-primary: var(--color-text-primary, #f1f5f9);
  --text-secondary: var(--color-text-secondary, #cbd5e1);
  --text-muted: var(--color-text-tertiary, #94a3b8);
  --border-primary: var(--color-border-primary, #334155);
  --border-subtle: var(--color-border-secondary, #1e293b);
  --accent: #2dd4bf;
  --accent-soft: rgba(45, 212, 191, 0.16);
  --ok-fg: #34d399;
  --ok-bg: rgba(16, 185, 129, 0.18);
  --warn-fg: #fbbf24;
  --warn-bg: rgba(245, 158, 11, 0.18);
  --crit-fg: #f87171;
  --crit-bg: rgba(239, 68, 68, 0.2);
  --info-fg: #60a5fa;
  --info-bg: rgba(59, 130, 246, 0.18);
  --acc-fg: #c4b5fd;
  --acc-bg: rgba(139, 92, 246, 0.2);
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  padding: 16px;
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: var(--font-ui);
  font-size: 13px;
  line-height: 1.5;
}

.app-shell {
  max-width: 1080px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.header-card {
  background: var(--bg-secondary);
  border: 1px solid var(--border-primary);
  border-radius: 10px;
  padding: 14px 16px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}

.header-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.01em;
}

.header-sub {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.meta-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}

.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: var(--bg-tertiary);
  color: var(--text-secondary);
  border: 1px solid var(--border-subtle);
}

.badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: transparent; }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: transparent; }
.badge-crit { background: var(--crit-bg); color: var(--crit-fg); border-color: transparent; }
.badge-info { background: var(--info-bg); color: var(--info-fg); border-color: transparent; }
.badge-acc { background: var(--acc-bg); color: var(--acc-fg); border-color: transparent; }

.banner {
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--border-primary);
  background: var(--bg-secondary);
  font-size: 12px;
}

.banner-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: transparent;
}

.banner-crit {
  background: var(--crit-bg);
  color: var(--crit-fg);
  border-color: transparent;
}

.card {
  background: var(--bg-secondary);
  border: 1px solid var(--border-primary);
  border-radius: 10px;
  padding: 14px 16px;
}

.section-title {
  margin: 0 0 10px;
  font-size: 13px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-secondary);
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
}

.kpi-card {
  background: var(--bg-secondary);
  border: 1px solid var(--border-primary);
  border-radius: 10px;
  padding: 12px 14px;
}

.kpi-label {
  font-size: 11px;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.kpi-value {
  font-size: 22px;
  font-weight: 700;
  margin-top: 2px;
}

.hero-posture {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 20px;
}

.ring-wrap {
  position: relative;
  width: 112px;
  height: 112px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
}

.ring-center {
  position: absolute;
  text-align: center;
}

.ring-score {
  font-size: 24px;
  font-weight: 800;
  line-height: 1;
}

.ring-max {
  font-size: 11px;
  color: var(--text-muted);
}

.pillar-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
}

.pillar-card {
  background: var(--bg-tertiary);
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.pillar-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-weight: 600;
}

.progress-track {
  height: 6px;
  border-radius: 999px;
  background: var(--border-subtle);
  overflow: hidden;
}

.progress-fill {
  height: 100%;
  border-radius: 999px;
  background: var(--accent);
}

.detail-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  font-size: 11px;
  color: var(--text-secondary);
}

.detail-chip {
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  border-radius: 4px;
  padding: 1px 6px;
}

.pill-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.pill-btn {
  appearance: none;
  border: 1px solid var(--border-primary);
  background: var(--bg-secondary);
  color: var(--text-secondary);
  border-radius: 999px;
  padding: 4px 10px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.pill-btn.active {
  background: var(--accent);
  color: #ffffff;
  border-color: var(--accent);
}

.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border-primary);
  border-radius: 10px;
  background: var(--bg-secondary);
}

table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 12px;
}

th, td {
  padding: 9px 11px;
  border-bottom: 1px solid var(--border-subtle);
  vertical-align: top;
}

th {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  background: var(--bg-tertiary);
}

tr.clickable {
  cursor: pointer;
}

tr.clickable:hover {
  background: var(--bg-tertiary);
}

tr.detail-row td {
  background: var(--bg-tertiary);
  padding: 12px 14px;
}

.detail-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.code-block {
  margin: 4px 0 0;
  padding: 8px 10px;
  border-radius: 6px;
  border: 1px solid var(--border-primary);
  background: var(--bg-secondary);
  font-family: var(--font-code);
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-word;
}

.finding-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.finding-item {
  border: 1px solid var(--border-subtle);
  background: var(--bg-tertiary);
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.empty-state {
  padding: 24px;
  text-align: center;
  color: var(--text-secondary);
  background: var(--bg-secondary);
  border: 1px dashed var(--border-primary);
  border-radius: 10px;
}
`;

const SHARED_BRIDGE_SCRIPT = `
var appRoot = document.getElementById('app');
var initRequestId = 1;
var isInitialized = false;
var currentToolInput = null;
var currentToolResult = null;
var pendingFrame = null;

function el(tag, className, text) {
  var node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function applyHostContext(ctx) {
  if (!ctx || typeof ctx !== 'object') {
    return;
  }
  if (ctx.theme === 'light' || ctx.theme === 'dark') {
    document.documentElement.setAttribute('data-theme', ctx.theme);
  }
  var vars = ctx.styles && ctx.styles.variables;
  if (vars && typeof vars === 'object') {
    var keys = Object.keys(vars);
    for (var i = 0; i < keys.length; i += 1) {
      var k = keys[i];
      var v = vars[k];
      if (
        /^--[a-zA-Z0-9_-]+$/.test(k) &&
        typeof v === 'string' &&
        v.indexOf(';') === -1 &&
        v.indexOf('{') === -1 &&
        v.indexOf('}') === -1 &&
        v.toLowerCase().indexOf('url(') === -1
      ) {
        document.documentElement.style.setProperty(k, v);
      }
    }
  }
}

function postNotification(method, params) {
  try {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage({
        jsonrpc: '2.0',
        method: method,
        params: params || {}
      }, '*');
    }
  } catch (_err) {
    // Ignore host postMessage errors in standalone preview.
  }
}

function notifySize() {
  if (pendingFrame !== null) {
    return;
  }
  pendingFrame = window.requestAnimationFrame(function () {
    pendingFrame = null;
    var docEl = document.documentElement;
    var body = document.body;
    var height = Math.max(docEl ? docEl.scrollHeight : 0, body ? body.scrollHeight : 0);
    var width = Math.max(docEl ? docEl.scrollWidth : 0, body ? body.scrollWidth : 0);
    postNotification('ui/notifications/size-changed', { width: width, height: height });
  });
}

function extractResultPayload(params) {
  if (!params || typeof params !== 'object') {
    return null;
  }
  if (params.structuredContent && typeof params.structuredContent === 'object') {
    return params.structuredContent;
  }
  if (Array.isArray(params.content) && params.content.length > 0) {
    var first = params.content[0];
    if (first && typeof first.text === 'string') {
      try {
        var parsed = JSON.parse(first.text);
        if (parsed && typeof parsed === 'object') {
          return parsed;
        }
      } catch (_parseErr) {
        return { rawText: first.text, isError: Boolean(params.isError) };
      }
    }
  }
  return params;
}

function renderWaiting(message) {
  clearNode(appRoot);
  var card = el('div', 'empty-state', message);
  appRoot.appendChild(card);
  notifySize();
}

function renderErrorCard(title, message) {
  clearNode(appRoot);
  var box = el('div', 'banner banner-crit');
  box.appendChild(el('strong', '', title + ': '));
  box.appendChild(document.createTextNode(message));
  appRoot.appendChild(box);
  notifySize();
}

window.addEventListener('message', function (event) {
  if (window.parent !== window && event.source !== window.parent) {
    return;
  }
  var msg = event.data;
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return;
  }
  if (msg.id === initRequestId && !isInitialized) {
    isInitialized = true;
    if (msg.result && msg.result.hostContext) {
      applyHostContext(msg.result.hostContext);
    }
    postNotification('ui/notifications/initialized', {});
    return;
  }
  if (msg.method === 'ui/notifications/host-context-changed') {
    applyHostContext(msg.params);
    return;
  }
  if (msg.method === 'ui/notifications/tool-input') {
    currentToolInput = msg.params && msg.params.arguments ? msg.params.arguments : msg.params;
    if (!currentToolResult && typeof onToolInput === 'function') {
      onToolInput(currentToolInput);
    }
    return;
  }
  if (msg.method === 'ui/notifications/tool-result') {
    currentToolResult = msg.params;
    var payload = extractResultPayload(msg.params);
    if (msg.params && msg.params.isError && (!payload || payload.ok === false)) {
      var errMsg = (payload && (payload.reason || payload.rawText)) || 'Tool execution returned an error.';
      renderErrorCard('Execution Error', String(errMsg));
      return;
    }
    if (payload && typeof onToolResult === 'function') {
      onToolResult(payload, msg.params);
      notifySize();
    }
  }
});

if (typeof ResizeObserver === 'function') {
  var ro = new ResizeObserver(function () {
    notifySize();
  });
  ro.observe(document.documentElement);
}

try {
  if (window.parent && window.parent !== window) {
    window.parent.postMessage({
      jsonrpc: '2.0',
      id: initRequestId,
      method: 'ui/initialize',
      params: {
        appInfo: { name: APP_NAME, version: '1.0.0' },
        appCapabilities: {},
        protocolVersion: '2026-01-26'
      }
    }, '*');
  }
} catch (_initErr) {
  // Ignore when loaded outside an iframe host.
}
`;

function buildMcpAppHtml(options: {
  readonly title: string;
  readonly appName: string;
  readonly appScript: string;
}): string {
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '  <meta charset="utf-8" />',
    '  <meta name="viewport" content="width=device-width, initial-scale=1" />',
    '  <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\';" />',
    `  <title>${options.title}</title>`,
    '  <style>',
    SHARED_APP_STYLES,
    '  </style>',
    '</head>',
    '<body>',
    '  <main id="app" class="app-shell" aria-live="polite"></main>',
    '  <script>',
    '(function () {',
    "  'use strict';",
    `  var APP_NAME = ${JSON.stringify(options.appName)};`,
    SHARED_BRIDGE_SCRIPT,
    options.appScript,
    '})();',
    '  </script>',
    '</body>',
    '</html>',
  ].join('\n');
}

const SCORECARD_SCRIPT = `
var PILLAR_LABELS = {
  services: 'Services',
  resources: 'Resources',
  ssh_kernel: 'SSH & Kernel',
  firewall_ids: 'Firewall & IDS',
  mail_health: 'Mail Health',
  patch_posture: 'Patch Posture'
};

var DETAIL_LABELS = {
  servicesTotal: 'Total',
  stoppedCount: 'Stopped',
  mariadbAlive: 'MariaDB',
  diskUsePct: 'Disk %',
  memoryAvailablePct: 'Mem Avail %',
  failedUnitsCount: 'Failed Units',
  rebootRequired: 'Reboot Req',
  sshdCollectedCount: 'SSHD Keys',
  sysctlCollectedCount: 'Sysctl Keys',
  ipv6GuardPresent: 'IPv6 Guard',
  advisorEvaluated: 'Checks',
  advisorFailed: 'Failed',
  listeningSocketsCount: 'Sockets',
  exposedInternalPortsCount: 'Exposed Ports',
  fail2banAvailable: 'Fail2Ban',
  crowdsecInstalled: 'CrowdSec',
  validCrowdsecBouncers: 'Bouncers',
  activeBansCount: 'Bans',
  paniclogBytes: 'Paniclog B',
  queueCount: 'Mail Queue',
  aptPendingUpgrades: 'APT Pending',
  aptSecurityUpgrades: 'APT Security',
  versionDrift: 'Drift'
};

function gradeBadgeClass(grade) {
  if (grade === 'healthy') return 'badge badge-ok';
  if (grade === 'degraded') return 'badge badge-warn';
  return 'badge badge-crit';
}

function severityBadgeClass(sev) {
  if (sev === 'critical') return 'badge badge-crit';
  if (sev === 'warn') return 'badge badge-warn';
  return 'badge badge-info';
}

function gradeStrokeColor(grade) {
  if (grade === 'healthy') return '#10b981';
  if (grade === 'degraded') return '#f59e0b';
  return '#ef4444';
}

function buildPostureRing(score, grade) {
  var wrap = el('div', 'ring-wrap');
  var ns = 'http://www.w3.org/2000/svg';
  var svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '112');
  svg.setAttribute('height', '112');
  svg.setAttribute('viewBox', '0 0 112 112');
  svg.setAttribute('aria-label', 'Posture score ' + score + ' out of 100');

  var radius = 46;
  var circumference = 2 * Math.PI * radius;
  var clamped = Math.max(0, Math.min(100, Number(score) || 0));
  var offset = circumference * (1 - clamped / 100);

  var track = document.createElementNS(ns, 'circle');
  track.setAttribute('cx', '56');
  track.setAttribute('cy', '56');
  track.setAttribute('r', String(radius));
  track.setAttribute('fill', 'none');
  track.setAttribute('stroke', 'var(--border-subtle)');
  track.setAttribute('stroke-width', '10');
  svg.appendChild(track);

  var arc = document.createElementNS(ns, 'circle');
  arc.setAttribute('cx', '56');
  arc.setAttribute('cy', '56');
  arc.setAttribute('r', String(radius));
  arc.setAttribute('fill', 'none');
  arc.setAttribute('stroke', gradeStrokeColor(grade));
  arc.setAttribute('stroke-width', '10');
  arc.setAttribute('stroke-linecap', 'round');
  arc.setAttribute('stroke-dasharray', String(circumference.toFixed(2)));
  arc.setAttribute('stroke-dashoffset', String(offset.toFixed(2)));
  arc.setAttribute('transform', 'rotate(-90 56 56)');
  svg.appendChild(arc);

  var center = el('div', 'ring-center');
  center.appendChild(el('div', 'ring-score', String(clamped)));
  center.appendChild(el('div', 'ring-max', '/ 100'));

  wrap.appendChild(svg);
  wrap.appendChild(center);
  return wrap;
}

function onToolInput(args) {
  var target = args && args.targetId ? String(args.targetId) : 'default';
  renderWaiting('Collecting host scorecard for target "' + target + '"...');
}

function onToolResult(data) {
  clearNode(appRoot);
  var score = typeof data.score === 'number' ? data.score : 0;
  var grade = typeof data.grade === 'string' ? data.grade : 'critical';

  var header = el('div', 'header-card');
  var titleBox = el('div');
  titleBox.appendChild(el('h1', 'header-title', 'Host Security & Reliability Scorecard'));
  titleBox.appendChild(el('p', 'header-sub', 'Target: ' + String(data.targetId || 'default')));
  header.appendChild(titleBox);

  var meta = el('div', 'meta-row');
  if (data.scope) meta.appendChild(el('span', 'badge', 'scope: ' + String(data.scope)));
  if (data.transport) meta.appendChild(el('span', 'badge', 'transport: ' + String(data.transport)));
  if (data.detectedVersion) meta.appendChild(el('span', 'badge', 'Hestia v' + String(data.detectedVersion)));
  meta.appendChild(el('span', gradeBadgeClass(grade), grade.toUpperCase()));
  header.appendChild(meta);
  appRoot.appendChild(header);

  if (data.versionDriftWarning) {
    appRoot.appendChild(el('div', 'banner banner-warn', 'Version Drift: ' + String(data.versionDriftWarning)));
  }

  var hero = el('div', 'card hero-posture');
  hero.appendChild(buildPostureRing(score, grade));
  var heroText = el('div');
  heroText.appendChild(el('div', 'section-title', 'Overall Host Posture'));
  var findingsList = Array.isArray(data.findings) ? data.findings : [];
  heroText.appendChild(el('p', '', 'Posture score ' + score + '/100 (' + grade + ') across evaluated pillars. Active findings: ' + findingsList.length + '.'));
  hero.appendChild(heroText);
  appRoot.appendChild(hero);

  var pillarsCard = el('div', 'card');
  pillarsCard.appendChild(el('h2', 'section-title', '6-Pillar Breakdown'));
  var pillarGrid = el('div', 'pillar-grid');
  var pillars = data.pillars && typeof data.pillars === 'object' ? data.pillars : {};
  var order = ['services', 'resources', 'ssh_kernel', 'firewall_ids', 'mail_health', 'patch_posture'];

  for (var i = 0; i < order.length; i += 1) {
    var key = order[i];
    var p = pillars[key];
    if (!p || typeof p !== 'object') continue;
    var card = el('div', 'pillar-card');
    var head = el('div', 'pillar-head');
    head.appendChild(el('span', '', PILLAR_LABELS[key] || key));
    var evaluated = p.status === 'evaluated' && typeof p.score === 'number';
    var maxScore = typeof p.maxScore === 'number' ? p.maxScore : 0;
    head.appendChild(el('span', evaluated ? 'badge badge-ok' : 'badge', evaluated ? String(p.score) + ' / ' + String(maxScore) : 'SSH Required'));
    card.appendChild(head);

    var track = el('div', 'progress-track');
    var fill = el('div', 'progress-fill');
    var pct = evaluated && maxScore > 0 ? Math.max(0, Math.min(100, Math.round((p.score / maxScore) * 100))) : 0;
    fill.style.width = String(pct) + '%';
    track.appendChild(fill);
    card.appendChild(track);

    if (p.details && typeof p.details === 'object') {
      var chips = el('div', 'detail-chips');
      var detailKeys = Object.keys(p.details);
      for (var j = 0; j < detailKeys.length; j += 1) {
        var dk = detailKeys[j];
        var dv = p.details[dk];
        if (dv === null || dv === undefined) continue;
        chips.appendChild(el('span', 'detail-chip', (DETAIL_LABELS[dk] || dk) + ': ' + String(dv)));
      }
      card.appendChild(chips);
    }
    pillarGrid.appendChild(card);
  }
  pillarsCard.appendChild(pillarGrid);
  appRoot.appendChild(pillarsCard);

  var findingsCard = el('div', 'card');
  findingsCard.appendChild(el('h2', 'section-title', 'Top Findings & Remediations (' + findingsList.length + ')'));
  if (findingsList.length === 0) {
    findingsCard.appendChild(el('div', 'empty-state', 'All evaluated checks passed with zero findings.'));
  } else {
    var rank = { critical: 0, warn: 1, info: 2 };
    var sorted = findingsList.slice().sort(function (a, b) {
      var ra = rank[a && a.severity] !== undefined ? rank[a.severity] : 9;
      var rb = rank[b && b.severity] !== undefined ? rank[b.severity] : 9;
      return ra - rb;
    });
    var listEl = el('div', 'finding-list');
    for (var k = 0; k < sorted.length; k += 1) {
      var item = sorted[k];
      if (!item || typeof item !== 'object') continue;
      var row = el('div', 'finding-item');
      var top = el('div', 'meta-row');
      top.appendChild(el('span', severityBadgeClass(item.severity), String(item.severity || 'info').toUpperCase()));
      top.appendChild(el('span', 'badge', String(item.id || 'CHECK')));
      if (item.pillar) top.appendChild(el('span', 'badge', PILLAR_LABELS[item.pillar] || String(item.pillar)));
      if (item.count !== undefined && item.count !== null) {
        top.appendChild(el('span', 'badge', 'count: ' + String(item.count)));
      }
      row.appendChild(top);
      row.appendChild(el('strong', '', String(item.title || '')));
      if (item.remediation) {
        row.appendChild(el('pre', 'code-block', String(item.remediation)));
      }
      listEl.appendChild(row);
    }
    findingsCard.appendChild(listEl);
  }
  appRoot.appendChild(findingsCard);
}

renderWaiting('Waiting for host scorecard telemetry...');
`;

const HARDENING_ADVISOR_SCRIPT = `
var SEVERITY_WEIGHT = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
var FILTER_PILLS = ['all', 'critical', 'high', 'medium', 'low', 'info', 'accepted'];
var activeFilter = 'all';
var expandedId = null;
var latestAdvisorData = null;

function badgeForSeverity(sev) {
  if (sev === 'critical' || sev === 'high') return 'badge badge-crit';
  if (sev === 'medium') return 'badge badge-warn';
  if (sev === 'low') return 'badge badge-info';
  return 'badge';
}

function badgeForStatus(status) {
  if (status === 'pass') return 'badge badge-ok';
  if (status === 'fail') return 'badge badge-crit';
  if (status === 'accepted') return 'badge badge-acc';
  return 'badge';
}

function sortFindings(list) {
  return list.slice().sort(function (a, b) {
    var ra = typeof a.riskScore === 'number' ? a.riskScore : 0;
    var rb = typeof b.riskScore === 'number' ? b.riskScore : 0;
    if (rb !== ra) return rb - ra;
    var sa = SEVERITY_WEIGHT[a.severity] || 0;
    var sb = SEVERITY_WEIGHT[b.severity] || 0;
    if (sb !== sa) return sb - sa;
    return String(a.id || '').localeCompare(String(b.id || ''));
  });
}

function filterFindings(list, filterKey) {
  if (filterKey === 'all') return list;
  if (filterKey === 'accepted') {
    return list.filter(function (f) { return f && f.status === 'accepted'; });
  }
  return list.filter(function (f) { return f && f.severity === filterKey && f.status !== 'accepted'; });
}

function countForFilter(list, filterKey) {
  return filterFindings(list, filterKey).length;
}

function renderAdvisorView() {
  var data = latestAdvisorData;
  if (!data) return;
  clearNode(appRoot);

  var header = el('div', 'header-card');
  var titleBox = el('div');
  titleBox.appendChild(el('h1', 'header-title', 'Host Hardening Advisor'));
  var plat = data.platform && typeof data.platform === 'object' ? data.platform : {};
  var osDesc = [plat.osId || 'unknown', plat.versionId || ''].filter(Boolean).join(' ');
  titleBox.appendChild(el('p', 'header-sub', 'Target: ' + String(data.targetId || 'default') + ' | Platform: ' + osDesc));
  header.appendChild(titleBox);

  var meta = el('div', 'meta-row');
  if (data.scope) meta.appendChild(el('span', 'badge', 'scope: ' + String(data.scope)));
  meta.appendChild(el('span', plat.toolkitInstalled ? 'badge badge-ok' : 'badge', plat.toolkitInstalled ? 'Toolkit Detected' : 'Distro Manual Mode'));
  if (data.detectedVersion) meta.appendChild(el('span', 'badge', 'Hestia v' + String(data.detectedVersion)));
  header.appendChild(meta);
  appRoot.appendChild(header);

  if (data.versionDriftWarning) {
    appRoot.appendChild(el('div', 'banner banner-warn', 'Version Drift: ' + String(data.versionDriftWarning)));
  }
  if (Array.isArray(data.warnings)) {
    for (var w = 0; w < data.warnings.length; w += 1) {
      appRoot.appendChild(el('div', 'banner banner-warn', String(data.warnings[w])));
    }
  }

  var summary = data.summary && typeof data.summary === 'object' ? data.summary : {};
  var kpis = el('div', 'kpi-grid');
  var kpiItems = [
    ['Posture Score', String(summary.postureScore !== undefined ? summary.postureScore : 0) + ' / 100'],
    ['Failed Checks', String(summary.failed !== undefined ? summary.failed : 0)],
    ['Accepted Checks', String(summary.accepted !== undefined ? summary.accepted : 0)],
    ['Passed Checks', String(summary.passed !== undefined ? summary.passed : 0)],
    ['Skipped Checks', String(summary.skipped !== undefined ? summary.skipped : 0)]
  ];
  for (var i = 0; i < kpiItems.length; i += 1) {
    var kcard = el('div', 'kpi-card');
    kcard.appendChild(el('div', 'kpi-label', kpiItems[i][0]));
    kcard.appendChild(el('div', 'kpi-value', kpiItems[i][1]));
    kpis.appendChild(kcard);
  }
  appRoot.appendChild(kpis);

  var allFindings = sortFindings(Array.isArray(data.findings) ? data.findings : []);

  var filterCard = el('div', 'card');
  filterCard.appendChild(el('h2', 'section-title', 'Severity & Acceptance Filter'));
  var pills = el('div', 'pill-bar');
  for (var p = 0; p < FILTER_PILLS.length; p += 1) {
    (function (pillKey) {
      var btn = el('button', 'pill-btn' + (activeFilter === pillKey ? ' active' : ''), pillKey.toUpperCase() + ' (' + countForFilter(allFindings, pillKey) + ')');
      btn.type = 'button';
      btn.addEventListener('click', function () {
        activeFilter = pillKey;
        expandedId = null;
        renderAdvisorView();
        notifySize();
      });
      pills.appendChild(btn);
    })(FILTER_PILLS[p]);
  }
  filterCard.appendChild(pills);
  appRoot.appendChild(filterCard);

  var filtered = filterFindings(allFindings, activeFilter);
  if (filtered.length === 0) {
    appRoot.appendChild(el('div', 'empty-state', 'No hardening findings match the selected filter ("' + activeFilter + '").'));
    return;
  }

  var wrap = el('div', 'table-wrap');
  var table = el('table');
  var thead = el('thead');
  var headRow = el('tr');
  var cols = ['Check ID', 'Category', 'Title', 'Severity', 'Status', 'Risk'];
  for (var c = 0; c < cols.length; c += 1) {
    headRow.appendChild(el('th', '', cols[c]));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  var tbody = el('tbody');
  for (var idx = 0; idx < filtered.length; idx += 1) {
    (function (item) {
      var tr = el('tr', 'clickable');
      tr.appendChild(el('td', '', String(item.id || '')));
      tr.appendChild(el('td', '', String(item.category || '')));

      var titleCell = el('td');
      titleCell.appendChild(el('strong', '', String(item.title || '')));
      if (item.lockoutRisk) {
        titleCell.appendChild(document.createTextNode(' '));
        titleCell.appendChild(el('span', 'badge badge-warn', 'Lockout Risk'));
      }
      tr.appendChild(titleCell);

      var sevCell = el('td');
      sevCell.appendChild(el('span', badgeForSeverity(item.severity), String(item.severity || 'info').toUpperCase()));
      tr.appendChild(sevCell);

      var statusCell = el('td');
      statusCell.appendChild(el('span', badgeForStatus(item.status), String(item.status || 'fail').toUpperCase()));
      tr.appendChild(statusCell);

      tr.appendChild(el('td', '', String(item.riskScore !== undefined ? item.riskScore : 0)));

      tr.addEventListener('click', function () {
        expandedId = expandedId === item.id ? null : item.id;
        renderAdvisorView();
        notifySize();
      });
      tbody.appendChild(tr);

      if (expandedId === item.id) {
        var detailTr = el('tr', 'detail-row');
        var detailTd = el('td');
        detailTd.colSpan = 6;
        var panel = el('div', 'detail-panel');

        if (item.rationale) {
          var ratBox = el('div');
          ratBox.appendChild(el('strong', '', 'Rationale: '));
          ratBox.appendChild(document.createTextNode(String(item.rationale)));
          panel.appendChild(ratBox);
        }

        if (item.evidence && typeof item.evidence === 'object') {
          var evBox = el('div');
          evBox.appendChild(el('strong', '', 'Evidence'));
          evBox.appendChild(el('pre', 'code-block', 'Probe: ' + String(item.evidence.command || '') + '\\nActual: ' + String(item.evidence.actual || '') + '\\nExpected: ' + String(item.evidence.expected || '')));
          panel.appendChild(evBox);
        }

        var rem = item.remediation && typeof item.remediation === 'object' ? item.remediation : {};
        var remMode = rem.mode === 'toolkit' ? 'Toolkit Remediation' : 'Distro Manual Remediation';
        var remBox = el('div');
        var remMeta = el('div', 'meta-row');
        remMeta.appendChild(el('span', rem.mode === 'toolkit' ? 'badge badge-ok' : 'badge badge-info', remMode));
        if (rem.toolkitRef || item.toolkitRef) {
          remMeta.appendChild(el('span', 'badge', 'Ref: ' + String(rem.toolkitRef || item.toolkitRef)));
        }
        remBox.appendChild(remMeta);
        if (rem.command) {
          remBox.appendChild(el('pre', 'code-block', String(rem.command)));
        }
        panel.appendChild(remBox);

        if (rem.lockoutWarning || item.lockoutRisk) {
          var lockMsg = rem.lockoutWarning || 'This change can sever active SSH or admin access. Verify a second session before applying.';
          panel.appendChild(el('div', 'banner banner-warn', 'Lockout Warning: ' + String(lockMsg)));
        }

        if (item.notes) {
          panel.appendChild(el('div', 'banner', 'Notes: ' + String(item.notes)));
        }

        detailTd.appendChild(panel);
        detailTr.appendChild(detailTd);
        tbody.appendChild(detailTr);
      }
    })(filtered[idx]);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  appRoot.appendChild(wrap);
}

function onToolInput(args) {
  var target = args && args.targetId ? String(args.targetId) : 'default';
  renderWaiting('Evaluating hardening checks for target "' + target + '"...');
}

function onToolResult(data) {
  latestAdvisorData = data;
  activeFilter = 'all';
  expandedId = null;
  renderAdvisorView();
}

renderWaiting('Waiting for host hardening advisor evaluation...');
`;

const FLEET_MATRIX_SCRIPT = `
function onToolInput(args) {
  var count = args && Array.isArray(args.targetIds) ? args.targetIds.length : 'all';
  renderWaiting('Probing fleet targets (' + String(count) + ')...');
}

function onToolResult(data) {
  clearNode(appRoot);

  var header = el('div', 'header-card');
  var titleBox = el('div');
  titleBox.appendChild(el('h1', 'header-title', 'Fleet Health Matrix'));
  titleBox.appendChild(el('p', 'header-sub', 'Multi-server reachability, HestiaCP version alignment, service status, and firewall bans'));
  header.appendChild(titleBox);
  appRoot.appendChild(header);

  var total = typeof data.totalTargets === 'number' ? data.totalTargets : 0;
  var reachable = typeof data.reachableCount === 'number' ? data.reachableCount : 0;
  var unreachable = typeof data.unreachableCount === 'number' ? data.unreachableCount : 0;
  var drift = typeof data.versionDriftCount === 'number' ? data.versionDriftCount : 0;

  var kpis = el('div', 'kpi-grid');
  var cards = [
    ['Total Targets', String(total)],
    ['Reachable', String(reachable)],
    ['Unreachable', String(unreachable)],
    ['Version Drift', String(drift)]
  ];
  for (var i = 0; i < cards.length; i += 1) {
    var kcard = el('div', 'kpi-card');
    kcard.appendChild(el('div', 'kpi-label', cards[i][0]));
    kcard.appendChild(el('div', 'kpi-value', cards[i][1]));
    kpis.appendChild(kcard);
  }
  appRoot.appendChild(kpis);

  var targets = Array.isArray(data.targets) ? data.targets : [];
  if (targets.length === 0) {
    appRoot.appendChild(el('div', 'empty-state', 'No fleet targets were probed.'));
    return;
  }

  var wrap = el('div', 'table-wrap');
  var table = el('table');
  var thead = el('thead');
  var headRow = el('tr');
  var cols = ['Target', 'Reachable', 'Detected Version', 'Drift', 'Services', 'Active Bans', 'Issues'];
  for (var c = 0; c < cols.length; c += 1) {
    headRow.appendChild(el('th', '', cols[c]));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  var tbody = el('tbody');
  for (var t = 0; t < targets.length; t += 1) {
    var entry = targets[t];
    if (!entry || typeof entry !== 'object') continue;
    var tr = el('tr');

    var idCell = el('td');
    idCell.appendChild(el('strong', '', String(entry.targetId || '')));
    if (entry.transport) {
      idCell.appendChild(document.createTextNode(' '));
      idCell.appendChild(el('span', 'badge', String(entry.transport)));
    }
    tr.appendChild(idCell);

    var reachCell = el('td');
    reachCell.appendChild(el('span', entry.reachable ? 'badge badge-ok' : 'badge badge-crit', entry.reachable ? 'Reachable' : 'Unreachable'));
    tr.appendChild(reachCell);

    var verText = entry.detectedVersion ? String(entry.detectedVersion) : 'unknown';
    if (entry.expectedVersion) {
      verText += ' (exp ' + String(entry.expectedVersion) + ')';
    }
    tr.appendChild(el('td', '', verText));

    var driftCell = el('td');
    driftCell.appendChild(el('span', entry.versionDrift ? 'badge badge-warn' : 'badge badge-ok', entry.versionDrift ? 'Drift' : 'Aligned'));
    tr.appendChild(driftCell);

    var svcCell = el('td');
    if (typeof entry.servicesRunning === 'number' && typeof entry.servicesTotal === 'number') {
      var svcOk = entry.servicesRunning === entry.servicesTotal;
      svcCell.appendChild(el('span', svcOk ? 'badge badge-ok' : 'badge badge-warn', String(entry.servicesRunning) + '/' + String(entry.servicesTotal)));
    } else {
      svcCell.appendChild(el('span', 'badge', 'n/a'));
    }
    tr.appendChild(svcCell);

    var bansText = typeof entry.activeBansCount === 'number' ? String(entry.activeBansCount) : 'n/a';
    tr.appendChild(el('td', '', bansText));

    var issues = [];
    if (entry.error) issues.push(String(entry.error));
    if (entry.versionDriftWarning) issues.push(String(entry.versionDriftWarning));
    if (Array.isArray(entry.stoppedServices) && entry.stoppedServices.length > 0) {
      issues.push('Stopped: ' + entry.stoppedServices.join(', '));
    }
    tr.appendChild(el('td', '', issues.length > 0 ? issues.join(' | ') : 'None'));

    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  appRoot.appendChild(wrap);
}

renderWaiting('Waiting for fleet health matrix probe results...');
`;

const SCORECARD_HTML = buildMcpAppHtml({
  title: 'HestiaCP Host Scorecard',
  appName: 'hestiacp-scorecard',
  appScript: SCORECARD_SCRIPT,
});

const HARDENING_ADVISOR_HTML = buildMcpAppHtml({
  title: 'HestiaCP Host Hardening Advisor',
  appName: 'hestiacp-hardening-advisor',
  appScript: HARDENING_ADVISOR_SCRIPT,
});

const FLEET_MATRIX_HTML = buildMcpAppHtml({
  title: 'HestiaCP Fleet Health Matrix',
  appName: 'hestiacp-fleet-matrix',
  appScript: FLEET_MATRIX_SCRIPT,
});

interface AppResourceSpec {
  readonly name: string;
  readonly uri: string;
  readonly title: string;
  readonly description: string;
  readonly html: string;
}

const MCP_APP_SPECS: readonly AppResourceSpec[] = [
  {
    name: 'hestia-ui-scorecard',
    uri: MCP_APP_URIS.scorecard,
    title: 'Host Security & Reliability Scorecard View',
    description:
      'Interactive SEP-1865 MCP App rendering the 0-100 host posture score, grade, 6-pillar breakdown, and top findings.',
    html: SCORECARD_HTML,
  },
  {
    name: 'hestia-ui-hardening-advisor',
    uri: MCP_APP_URIS.hardeningAdvisor,
    title: 'Host Hardening Advisor View',
    description:
      'Interactive SEP-1865 MCP App rendering severity filters, sorted HX-* hardening findings, 2-way remediations, and lockout risk warnings.',
    html: HARDENING_ADVISOR_HTML,
  },
  {
    name: 'hestia-ui-fleet-matrix',
    uri: MCP_APP_URIS.fleetMatrix,
    title: 'Fleet Health Matrix View',
    description:
      'Interactive SEP-1865 MCP App rendering multi-server reachability, version drift, service counts, active bans, and issues.',
    html: FLEET_MATRIX_HTML,
  },
];

/**
 * Registers all 3 self-contained SEP-1865 MCP App HTML UI resources (`ui://hestiacp/*.html`).
 */
export function registerMcpAppResources(server: McpServer): void {
  for (const spec of MCP_APP_SPECS) {
    server.registerResource(
      spec.name,
      spec.uri,
      {
        title: spec.title,
        description: spec.description,
        mimeType: MCP_APP_MIME_TYPE,
        _meta: createAppResourceMeta(),
      },
      async (uri) => ({
        contents: [
          {
            uri: uri.href,
            mimeType: MCP_APP_MIME_TYPE,
            _meta: createAppResourceMeta(),
            text: spec.html,
          },
        ],
      }),
    );
  }
}
