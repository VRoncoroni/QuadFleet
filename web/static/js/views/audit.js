import { api } from '../api.js';
import { h, mount, badge, select, table } from '../dom.js';
import { formatTimestamp } from '../util.js';

const PAGE = 50;

export async function render({ main }) {
  let offset = 0;
  const f = {
    web_user: h('input', { placeholder: 'Web user', 'aria-label': 'Web user', size: 14 }),
    host: h('input', { placeholder: 'Host', 'aria-label': 'Host', size: 14 }),
    action: select([['', 'All actions'], ...['start', 'stop', 'restart', 'daemon-reload', 'reveal_secrets', 'login', 'logout',
      'host.create', 'host.update', 'host.delete', 'user.create', 'user.update', 'user.delete', 'permission.create', 'permission.delete'].map((a) => [a, a])], '', { 'aria-label': 'Action' }),
    result: select([['', 'All results'], ['success', 'Success'], ['failure', 'Failure']], '', { 'aria-label': 'Result' }),
    q: h('input', { type: 'search', placeholder: 'Search unit, details…', 'aria-label': 'Search' }),
  };
  const out = h('div');
  const pager = h('div', { class: 'pager' });

  async function load() {
    const params = new URLSearchParams({ limit: PAGE, offset });
    for (const [k, el] of Object.entries(f)) if (el.value.trim()) params.set(k, el.value.trim());
    const res = await api.get(`/api/admin/audit?${params}`);
    mount(out, table(['Time', 'Web user', 'Source IP', 'Host', 'Linux user', 'Unit', 'Action', 'Result', 'Details'],
      res.entries.map((e) => h('tr', {},
        h('td', { class: 'mono' }, formatTimestamp(e.timestamp)),
        h('td', {}, e.web_user || '—'),
        h('td', { class: 'mono' }, e.source_ip),
        h('td', {}, e.host),
        h('td', {}, e.linux_user),
        h('td', {}, e.unit),
        h('td', {}, h('span', { class: 'tag' }, e.action)),
        h('td', {}, badge(e.result, e.result === 'success' ? 'ok' : 'bad')),
        h('td', { class: 'small' }, e.details))), 'No audit entry'));
    const last = Math.min(offset + PAGE, res.total);
    mount(pager,
      h('span', { class: 'muted small' }, res.total ? `${offset + 1}–${last} of ${res.total}` : ''),
      h('button', { class: 'small', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, 'Previous'),
      h('button', { class: 'small', disabled: last >= res.total, onclick: () => { offset += PAGE; load(); } }, 'Next'));
  }
  const apply = () => { offset = 0; load(); };
  for (const el of [f.action, f.result]) el.addEventListener('change', apply);
  for (const el of [f.web_user, f.host, f.q]) el.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') apply(); });

  mount(main,
    h('div', { class: 'page-head' }, h('h1', {}, 'Audit log')),
    h('div', { class: 'card flush' },
      h('div', { class: 'toolbar pad' }, f.web_user, f.host, f.action, f.result, f.q, h('button', { onclick: apply }, 'Search')),
      out, pager));
  await load();
}
