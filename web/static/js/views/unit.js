import { api } from '../api.js';
import { h, mount, badge, select, table, toast } from '../dom.js';
import {
  stateClass, formatBytes, formatDuration, formatNanoseconds, canOperate, buildHash, formatTimestamp,
  priorityName, PRIORITIES,
} from '../util.js';
import { runAction, daemonReload } from './actions.js';

const TABS = [['status', 'Status & metrics'], ['logs', 'Logs'], ['config', 'Configuration']];

export async function render({ main, route }) {
  const [host, user, unit] = route.params;
  if (!host || !user || !unit) throw new Error('Invalid unit address');
  const base = api.unitPath(host, user, unit);
  let tab = route.query.tab || 'status';
  let detail = null;
  let timers = [];

  const title = h('h1', {}, unit);
  const stateBadge = h('span');
  const actionsBox = h('span', { class: 'btn-group' });
  const tabsBox = h('div', { class: 'tabs', role: 'tablist' });
  const body = h('div');

  mount(main,
    h('div', { class: 'crumbs' }, h('a', { href: '#/' }, 'Dashboard'), ' / ',
      h('a', { href: buildHash('', [], { host }) }, host), ' / ',
      h('a', { href: buildHash('', [], { host, user }) }, user)),
    h('div', { class: 'page-head' }, title, stateBadge, h('div', { class: 'spacer' }), actionsBox),
    tabsBox,
    body);

  function clearTimers() {
    timers.forEach(clearInterval);
    timers = [];
  }

  async function loadDetail() {
    detail = await api.get(base);
    const u = detail.unit;
    mount(stateBadge, badge(`${u.active_state} (${u.sub_state})`, stateClass(u.active_state, u.sub_state)));
    const op = canOperate(detail.role);
    const act = (a, cls = '') => h('button', {
      class: cls, disabled: !op, title: op ? '' : 'Operator role required',
      onclick: async () => { if (await runAction(host, user, unit, a)) refresh(); },
    }, a[0].toUpperCase() + a.slice(1));
    mount(actionsBox,
      act('start'), act('stop', 'danger'), act('restart'),
      h('button', {
        disabled: !detail.can_daemon_reload,
        title: detail.can_daemon_reload ? 'systemctl --user daemon-reload' : 'Operator role on all units of the account required',
        onclick: async () => { if (await daemonReload(host, user)) refresh(); },
      }, 'Reload daemon'));
  }

  function drawTabs() {
    mount(tabsBox, TABS.map(([id, label]) => h('button', {
      class: id === tab ? 'active' : '', role: 'tab', 'aria-selected': id === tab ? 'true' : 'false',
      onclick: () => {
        tab = id;
        history.replaceState(null, '', buildHash('unit', [host, user, unit], { tab }));
        drawTabs();
        drawBody();
      },
    }, label)));
  }

  async function drawBody() {
    clearTimers();
    mount(body, h('p', { class: 'muted' }, 'Loading…'));
    try {
      if (tab === 'logs') await drawLogs();
      else if (tab === 'config') await drawConfig(false);
      else drawStatus();
    } catch (e) {
      mount(body, h('div', { class: 'alert bad' }, e.message));
    }
  }

  function drawStatus() {
    const u = detail.unit;
    const p = detail.properties || {};
    const metric = (label, value) => h('div', { class: 'metric' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value));
    const filter = h('input', { type: 'search', placeholder: 'Filter properties…', 'aria-label': 'Filter properties' });
    const propsBox = h('div');
    const drawProps = () => {
      const needle = filter.value.toLowerCase();
      const keys = Object.keys(p).sort().filter((k) => !needle || k.toLowerCase().includes(needle) || String(p[k]).toLowerCase().includes(needle));
      mount(propsBox, h('div', { class: 'props' }, table(['Property', 'Value'], keys.map((k) => h('tr', {}, h('td', {}, k), h('td', {}, p[k]))))));
    };
    filter.addEventListener('input', drawProps);
    drawProps();
    mount(body,
      h('div', { class: 'metrics' },
        metric('State', `${u.active_state} / ${u.sub_state}`),
        metric('Main PID', u.main_pid || '—'),
        metric('Memory', formatBytes(u.memory_current_bytes)),
        metric('CPU time', formatNanoseconds(u.cpu_usage_nsec)),
        metric('Uptime', formatDuration(u.uptime_seconds)),
        metric('Restarts', u.n_restarts ?? '—'),
        metric('Last exit code', u.exec_main_status ?? '—'),
        metric('Result', u.result || '—'),
        metric('Quadlet file', `${u.quadlet_file} (${u.kind})`),
        metric('Active since', u.active_enter_timestamp || '—')),
      h('div', { class: 'card flush' },
        h('div', { class: 'toolbar pad' }, h('h2', {}, 'systemd properties'), h('div', { class: 'spacer' }), filter),
        propsBox));
  }

  async function drawLogs() {
    const lines = select([['50', '50 lines'], ['100', '100 lines'], ['200', '200 lines'], ['500', '500 lines'], ['1000', '1000 lines'], ['5000', '5000 lines']], '200', { 'aria-label': 'Lines' });
    const prio = select([['', 'All levels'], ...PRIORITIES.map((p, i) => [String(i), `≤ ${p}`])], '', { 'aria-label': 'Priority' });
    const since = h('input', { placeholder: 'Since (e.g. -1h, today)', 'aria-label': 'Since', size: 18 });
    const q = h('input', { type: 'search', placeholder: 'Search text…', 'aria-label': 'Search' });
    const follow = h('input', { type: 'checkbox' });
    const out = h('div', { class: 'logs', role: 'log' });
    const info = h('span', { class: 'muted small' });
    const load = async () => {
      const params = new URLSearchParams({ lines: lines.value });
      if (prio.value) params.set('priority', prio.value);
      if (since.value.trim()) params.set('since', since.value.trim());
      if (q.value.trim()) params.set('q', q.value.trim());
      try {
        const res = await api.get(`${base}/logs?${params}`);
        const atBottom = out.scrollTop + out.clientHeight >= out.scrollHeight - 20;
        mount(out, res.entries.length ? res.entries.map((e) => h('div', { class: `log-line p${e.priority}` },
          h('span', { class: 'ts' }, formatTimestamp(e.timestamp)),
          h('span', { class: 'prio' }, priorityName(e.priority)),
          h('span', { class: 'msg' }, e.message))) : h('div', { class: 'empty' }, 'No log entry'));
        info.textContent = `${res.entries.length} entries · ${new Date().toLocaleTimeString()}`;
        if (atBottom || !follow.checked) out.scrollTop = out.scrollHeight;
      } catch (e) {
        mount(out, h('div', { class: 'alert bad' }, e.message));
      }
    };
    for (const el of [lines, prio]) el.addEventListener('change', load);
    for (const el of [since, q]) el.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') load(); });
    follow.addEventListener('change', () => {
      clearTimers();
      if (follow.checked) timers.push(setInterval(() => { if (!document.hidden) load(); }, 5000));
    });
    mount(body,
      h('div', { class: 'toolbar' }, lines, prio, since, q, h('button', { onclick: load }, 'Apply'),
        h('label', { class: 'check' }, follow, 'Auto-refresh (5s)'), h('div', { class: 'spacer' }), info),
      out);
    await load();
  }

  async function drawConfig(reveal) {
    const qs = reveal ? '?reveal=true' : '';
    const [cfg, ins] = await Promise.all([api.get(`${base}/config${qs}`), api.get(`${base}/inspect${qs}`)]);
    const c = cfg.config;
    const op = canOperate(detail.role);
    const panel = (label, sub, text) => h('div', { class: 'code-panel' },
      h('div', { class: 'head' }, h('h3', {}, label), h('span', { class: 'muted small mono' }, sub)),
      h('pre', { class: 'code' }, text));
    mount(body,
      h('div', { class: 'toolbar' },
        cfg.masked
          ? h('span', { class: 'muted' }, 'Sensitive values (passwords, tokens, keys…) are masked.')
          : h('span', { class: 'badge warn' }, 'Secrets revealed — this access was audited'),
        h('div', { class: 'spacer' }),
        cfg.masked
          ? h('button', { disabled: !op, title: op ? '' : 'Operator role required', onclick: () => drawConfig(true).catch((e) => toast(e.message, 'bad')) }, 'Reveal secrets')
          : h('button', { onclick: () => drawConfig(false) }, 'Mask secrets')),
      h('div', { class: 'code-grid' },
        panel('Quadlet source', c.quadlet_file, c.quadlet_source),
        panel('Generated systemd unit', 'systemctl --user cat', c.generated_unit),
        panel('podman inspect', `${ins.inspect.containers.length} container(s)`,
          ins.inspect.containers.length ? JSON.stringify(ins.inspect.containers, null, 2) : 'No container found for this unit.')));
  }

  async function refresh() {
    try {
      await loadDetail();
      if (tab === 'status') drawStatus();
    } catch (e) {
      toast(e.message, 'bad');
    }
  }

  await loadDetail();
  drawTabs();
  await drawBody();
  return clearTimers;
}
