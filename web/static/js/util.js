// Pure helpers (no DOM access) — unit-tested with `node --test`.

export function formatBytes(n) {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = Number(n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || seconds < 0) return '—';
  const s = Math.floor(seconds);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

export function formatNanoseconds(ns) {
  if (ns === null || ns === undefined) return '—';
  return formatDuration(ns / 1e9);
}

export function formatTimestamp(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// stateClass maps systemd states to a badge class: ok | bad | warn | idle.
export function stateClass(activeState, subState) {
  switch (activeState) {
    case 'active':
      return subState === 'exited' ? 'idle' : 'ok';
    case 'failed':
      return 'bad';
    case 'activating':
    case 'deactivating':
    case 'reloading':
      return 'warn';
    default:
      return 'idle';
  }
}

// stateKey groups a unit for dashboard filtering: running | failed | inactive | transition.
export function stateKey(unit) {
  if (unit.active_state === 'failed') return 'failed';
  if (unit.active_state === 'active') return 'running';
  if (['activating', 'deactivating', 'reloading'].includes(unit.active_state)) return 'transition';
  return 'inactive';
}

export const PRIORITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];

export function priorityName(p) {
  return PRIORITIES[p] ?? String(p);
}

export function canOperate(role) {
  return role === 'operator' || role === 'admin';
}

// parseRoute parses a location hash like "#/unit/h/u/x.service?tab=logs".
export function parseRoute(hash) {
  const raw = (hash || '').replace(/^#/, '') || '/';
  const [path, qs = ''] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  const query = Object.fromEntries(new URLSearchParams(qs));
  return { name: parts[0] || 'dashboard', params: parts.slice(1), query };
}

export function buildHash(name, params = [], query = {}) {
  const path = [name, ...params].map(encodeURIComponent).join('/');
  const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '' && v !== undefined && v !== null)).toString();
  return `#/${path}${qs ? `?${qs}` : ''}`;
}

// flattenOverview turns the /api/overview payload into table rows.
export function flattenOverview(overview) {
  const rows = [];
  for (const host of overview.hosts || []) {
    for (const user of host.users || []) {
      for (const unit of user.units || []) {
        rows.push({ host: host.name, hostStatus: host.status, linuxUser: user.linux_user, ...unit });
      }
    }
  }
  return rows;
}

export function summarize(rows) {
  const s = { total: rows.length, running: 0, failed: 0, inactive: 0, transition: 0 };
  for (const r of rows) s[stateKey(r)]++;
  return s;
}

export function filterRows(rows, { host = '', user = '', state = '', text = '' } = {}) {
  const needle = text.trim().toLowerCase();
  return rows.filter((r) =>
    (!host || r.host === host) &&
    (!user || r.linuxUser === user) &&
    (!state || stateKey(r) === state) &&
    (!needle || `${r.unit_name} ${r.quadlet_file} ${r.description || ''}`.toLowerCase().includes(needle)));
}

export function uniqueSorted(values) {
  return [...new Set(values.filter(Boolean))].sort();
}
