import { api } from '../api.js';
import { h, mount, badge, select, table } from '../dom.js';
import {
  flattenOverview, filterRows, summarize, uniqueSorted, stateClass, formatBytes, formatDuration,
  canOperate, buildHash, formatTimestamp,
} from '../util.js';
import { runAction, daemonReload } from './actions.js';

const REFRESH_MS = 30000;

export async function render({ main, route }) {
  const filters = {
    host: route.query.host || '',
    user: route.query.user || '',
    state: route.query.state || '',
    text: route.query.q || '',
  };
  let overview = { hosts: [] };
  let loading = false;

  const tiles = h('div', { class: 'tiles' });
  const alerts = h('div');
  const hostsBox = h('div', { class: 'host-list' });
  const tableBox = h('div');
  const updated = h('span', { class: 'muted small' });
  const hostSel = select([['', 'All hosts']], '', { 'aria-label': 'Host' });
  const userSel = select([['', 'All Linux users']], '', { 'aria-label': 'Linux user' });
  const stateSel = select([['', 'All states'], ['running', 'Running'], ['failed', 'Failed'], ['inactive', 'Inactive'], ['transition', 'Transitioning']], filters.state, { 'aria-label': 'State' });
  const search = h('input', { type: 'search', placeholder: 'Search units…', value: filters.text, 'aria-label': 'Search' });
  const refreshBtn = h('button', { onclick: () => load() }, 'Refresh');

  const syncHash = () => {
    const hash = buildHash('', [], { host: filters.host, user: filters.user, state: filters.state, q: filters.text });
    history.replaceState(null, '', hash.replace('#//', '#/'));
  };
  for (const [el, key] of [[hostSel, 'host'], [userSel, 'user'], [stateSel, 'state']]) {
    el.addEventListener('change', () => { filters[key] = el.value; syncHash(); draw(); });
  }
  search.addEventListener('input', () => { filters.text = search.value; syncHash(); draw(); });

  mount(main,
    h('div', { class: 'page-head' }, h('h1', {}, 'Dashboard'), h('div', { class: 'spacer' }), updated, refreshBtn),
    tiles,
    alerts,
    h('div', { class: 'card' }, h('h2', {}, 'Hosts'), hostsBox),
    h('div', { class: 'card flush' },
      h('div', { class: 'toolbar pad' }, hostSel, userSel, stateSel, search),
      tableBox));

  function fillSelect(sel, values, label, current) {
    mount(sel, h('option', { value: '' }, label), values.map((v) => h('option', { value: v, selected: v === current }, v)));
  }

  function draw() {
    const rows = flattenOverview(overview);
    fillSelect(hostSel, uniqueSorted(overview.hosts.map((x) => x.name)), 'All hosts', filters.host);
    fillSelect(userSel, uniqueSorted(rows.map((r) => r.linuxUser)), 'All Linux users', filters.user);
    const s = summarize(rows);
    const online = overview.hosts.filter((x) => x.status === 'online').length;
    mount(tiles,
      tile('Hosts online', `${online} / ${overview.hosts.length}`, online === overview.hosts.length ? 'ok' : 'bad'),
      tile('Units', s.total),
      tile('Running', s.running, 'ok'),
      tile('Failed', s.failed, s.failed ? 'bad' : ''),
      tile('Inactive', s.inactive));

    const errs = [];
    for (const host of overview.hosts) {
      if (host.error) errs.push(`${host.name}: ${host.error}`);
      for (const u of host.users) if (u.error) errs.push(`${host.name} / ${u.linux_user}: ${u.error}`);
    }
    mount(alerts, errs.map((e) => h('div', { class: 'alert warn' }, e)));

    mount(hostsBox, overview.hosts.length ? overview.hosts.map(hostCard) : h('p', { class: 'muted' }, 'No host is assigned to you yet. Ask an administrator for access.'));

    const filtered = filterRows(rows, filters);
    mount(tableBox, table(
      ['Host', 'Linux user', 'Unit', 'Kind', 'State', { label: 'Memory', class: 'num' }, { label: 'Uptime', class: 'num' }, 'Actions'],
      filtered.map(unitRow),
      rows.length ? 'No unit matches the filters' : 'No Quadlet unit found'));
  }

  function tile(label, value, cls = '') {
    return h('div', { class: `tile ${cls}` }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value));
  }

  function hostCard(host) {
    const st = host.status === 'online' ? 'ok' : host.status === 'unknown' ? 'idle' : 'bad';
    return h('div', { class: 'host-item' },
      h('div', { class: 'row' },
        h('strong', {}, host.name),
        badge(host.status, st)),
      h('div', { class: 'muted small' },
        host.connector_type === 'ssh' ? 'SSH' : 'Agent (mTLS)',
        host.agent_version ? ` · v${host.agent_version}` : '',
        host.last_seen_at ? ` · seen ${formatTimestamp(host.last_seen_at)}` : ''),
      h('div', { class: 'users' }, host.users.map((u) => h('span', { class: 'btn-group' },
        h('a', { class: 'tag', href: buildHash('', [], { host: host.name, user: u.linux_user }).replace('#//', '#/') }, u.linux_user),
        u.can_daemon_reload && h('button', {
          class: 'small', title: 'systemctl --user daemon-reload',
          onclick: async () => { if (await daemonReload(host.name, u.linux_user)) load(); },
        }, 'Reload')))));
  }

  function unitRow(r) {
    const link = buildHash('unit', [r.host, r.linuxUser, r.unit_name]);
    const op = canOperate(r.role);
    const act = (a) => h('button', {
      class: 'small', disabled: !op, title: op ? '' : 'Operator role required',
      onclick: async () => { if (await runAction(r.host, r.linuxUser, r.unit_name, a)) load(); },
    }, a);
    return h('tr', {},
      h('td', {}, r.host),
      h('td', {}, r.linuxUser),
      h('td', {}, h('a', { href: link }, r.unit_name), h('div', { class: 'muted small' }, r.quadlet_file)),
      h('td', {}, h('span', { class: 'tag' }, r.kind)),
      h('td', {}, badge(`${r.active_state}${r.sub_state ? ` (${r.sub_state})` : ''}`, stateClass(r.active_state, r.sub_state))),
      h('td', { class: 'num' }, formatBytes(r.memory_current_bytes)),
      h('td', { class: 'num' }, formatDuration(r.uptime_seconds)),
      h('td', {}, h('span', { class: 'btn-group' }, act('start'), act('stop'), act('restart'))));
  }

  async function load() {
    if (loading) return;
    loading = true;
    refreshBtn.disabled = true;
    try {
      overview = await api.get('/api/overview');
      updated.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      draw();
    } catch (e) {
      mount(alerts, h('div', { class: 'alert bad' }, e.message));
    } finally {
      loading = false;
      refreshBtn.disabled = false;
    }
  }

  await load();
  const timer = setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
  return () => clearInterval(timer);
}
