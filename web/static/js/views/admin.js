import { api } from '../api.js';
import { h, mount, badge, select, table, field, toast } from '../dom.js';
import { formatTimestamp, buildHash } from '../util.js';

const TABS = [['hosts', 'Hosts'], ['users', 'Users'], ['permissions', 'Permissions']];

async function guarded(fn, okMessage) {
  try {
    const res = await fn();
    if (okMessage) toast(okMessage, 'ok');
    return res ?? true;
  } catch (e) {
    toast(e.message, 'bad');
    return null;
  }
}

export async function render({ main, route, me }) {
  let tab = route.query.tab || 'hosts';
  const tabs = h('div', { class: 'tabs', role: 'tablist' });
  const body = h('div');
  mount(main, h('div', { class: 'page-head' }, h('h1', {}, 'Administration')), tabs, body);

  function drawTabs() {
    mount(tabs, TABS.map(([id, label]) => h('button', {
      class: id === tab ? 'active' : '',
      role: 'tab',
      onclick: () => { tab = id; history.replaceState(null, '', buildHash('admin', [], { tab })); drawTabs(); draw(); },
    }, label)));
  }

  async function draw() {
    try {
      if (tab === 'users') await drawUsers();
      else if (tab === 'permissions') await drawPermissions();
      else await drawHosts();
    } catch (e) {
      mount(body, h('div', { class: 'alert bad' }, e.message));
    }
  }

  // ---- Hosts ---------------------------------------------------------------
  async function drawHosts(editing = null) {
    const { hosts } = await api.get('/api/admin/hosts');
    const v = editing || { connector_type: 'agent_mtls' };
    const inp = (name, attrs = {}) => h('input', { name, value: v[name] || '', ...attrs });
    const name = inp('name', { required: true, placeholder: 'srv-prod-01' });
    const address = inp('address', { required: true, placeholder: 'srv-prod-01.example.com:9443' });
    const type = select([['agent_mtls', 'Agent (mTLS)'], ['ssh', 'SSH (agent-less)']], v.connector_type);
    const tlsServerName = inp('tls_server_name', { placeholder: 'defaults to the address host' });
    const tlsCert = inp('tls_cert_ref', { placeholder: 'optional CA bundle path' });
    const sshUser = inp('ssh_user', { placeholder: 'quadfleet-ctrl' });
    const sshKey = inp('ssh_key_ref', { placeholder: 'optional private key path' });
    const hostKey = h('textarea', { name: 'ssh_host_key', placeholder: 'ssh-ed25519 AAAA… (content of /etc/ssh/ssh_host_ed25519_key.pub)' }, v.ssh_host_key || '');
    const agentFields = h('div', { class: 'form-grid wide' }, field('TLS server name', tlsServerName), field('CA bundle (tls_cert_ref)', tlsCert));
    const sshFields = h('div', { class: 'form-grid wide' }, field('SSH user', sshUser), field('SSH private key (ssh_key_ref)', sshKey), field('Pinned host key', hostKey, 'wide'));
    const toggle = () => { agentFields.hidden = type.value !== 'agent_mtls'; sshFields.hidden = type.value !== 'ssh'; };
    type.addEventListener('change', toggle);
    toggle();

    const form = h('form', {
      class: 'form-grid',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const payload = {
          name: name.value.trim(), address: address.value.trim(), connector_type: type.value,
          tls_server_name: tlsServerName.value.trim(), tls_cert_ref: tlsCert.value.trim(),
          ssh_user: sshUser.value.trim(), ssh_key_ref: sshKey.value.trim(), ssh_host_key: hostKey.value.trim(),
        };
        const ok = await guarded(() => (editing ? api.put(`/api/admin/hosts/${editing.id}`, payload) : api.post('/api/admin/hosts', payload)),
          editing ? 'Host updated' : 'Host added');
        if (ok) drawHosts();
      },
    }, field('Name', name), field('Address', address), field('Connector', type), agentFields, sshFields,
    h('div', { class: 'btn-group wide' },
      h('button', { class: 'primary', type: 'submit' }, editing ? 'Save host' : 'Add host'),
      editing && h('button', { type: 'button', onclick: () => drawHosts() }, 'Cancel')));

    mount(body,
      h('div', { class: 'card flush' }, table(['Name', 'Address', 'Connector', 'Status', 'Agent', 'Linux users', 'Last seen', ''],
        hosts.map((x) => h('tr', {},
          h('td', {}, h('strong', {}, x.name)),
          h('td', { class: 'mono' }, x.address),
          h('td', {}, x.connector_type),
          h('td', {}, badge(x.status, x.status === 'online' ? 'ok' : x.status === 'unknown' ? 'idle' : 'bad'), x.status_message && h('div', { class: 'muted small' }, x.status_message)),
          h('td', {}, x.agent_version || '—'),
          h('td', {}, x.linux_users.join(', ') || '—'),
          h('td', {}, formatTimestamp(x.last_seen_at)),
          h('td', {}, h('span', { class: 'btn-group' },
            h('button', { class: 'small', onclick: async () => { const r = await guarded(() => api.post(`/api/admin/hosts/${x.id}/check`)); if (r) { toast(r.error ? `${x.name}: ${r.error}` : `${x.name} is online`, r.error ? 'bad' : 'ok'); drawHosts(); } } }, 'Check'),
            h('button', { class: 'small', onclick: () => drawHosts(x) }, 'Edit'),
            h('button', { class: 'small danger', onclick: async () => { if (confirm(`Delete host ${x.name} and its permissions?`) && await guarded(() => api.del(`/api/admin/hosts/${x.id}`), 'Host deleted')) drawHosts(); } }, 'Delete'))))),
        'No host registered yet')),
      h('div', { class: 'card' }, h('h2', {}, editing ? `Edit ${editing.name}` : 'Add a host'), form));
  }

  // ---- Users ---------------------------------------------------------------
  async function drawUsers() {
    const { users } = await api.get('/api/admin/users');
    const username = h('input', { required: true, autocomplete: 'off' });
    const display = h('input');
    const password = h('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
    const isAdmin = h('input', { type: 'checkbox' });
    const form = h('form', {
      class: 'form-grid',
      onsubmit: async (ev) => {
        ev.preventDefault();
        if (await guarded(() => api.post('/api/admin/users', { username: username.value.trim(), display_name: display.value, password: password.value, admin: isAdmin.checked }), 'User created')) drawUsers();
      },
    }, field('Username', username), field('Display name', display), field('Password (min. 10 chars)', password),
    h('label', { class: 'check' }, isAdmin, 'Global administrator'),
    h('div', { class: 'wide' }, h('button', { class: 'primary', type: 'submit' }, 'Create local user')));

    const resetPassword = async (u) => {
      const pw = prompt(`New password for ${u.username} (min. 10 characters):`);
      if (pw && await guarded(() => api.put(`/api/admin/users/${u.id}`, { password: pw }), 'Password updated')) drawUsers();
    };
    mount(body,
      h('div', { class: 'card flush' }, table(['Username', 'Display name', 'Source', 'Status', 'Created', 'Last login', ''],
        users.map((u) => h('tr', {},
          h('td', {}, h('strong', {}, u.username)),
          h('td', {}, u.display_name || '—'),
          h('td', {}, h('span', { class: 'tag' }, u.auth_source)),
          h('td', {}, u.disabled ? badge('disabled', 'bad') : badge('active', 'ok')),
          h('td', {}, formatTimestamp(u.created_at)),
          h('td', {}, formatTimestamp(u.last_login_at)),
          h('td', {}, h('span', { class: 'btn-group' },
            u.auth_source === 'local' && h('button', { class: 'small', onclick: () => resetPassword(u) }, 'Reset password'),
            u.username !== me.username && h('button', { class: 'small', onclick: async () => { if (await guarded(() => api.put(`/api/admin/users/${u.id}`, { disabled: !u.disabled }), u.disabled ? 'User enabled' : 'User disabled')) drawUsers(); } }, u.disabled ? 'Enable' : 'Disable'),
            u.username !== me.username && h('button', { class: 'small danger', onclick: async () => { if (confirm(`Delete ${u.username}?`) && await guarded(() => api.del(`/api/admin/users/${u.id}`), 'User deleted')) drawUsers(); } }, 'Delete'))))))),
      h('div', { class: 'card' }, h('h2', {}, 'Create a local user'),
        h('p', { class: 'muted small' }, 'OIDC users are created automatically on their first login; grant access to their groups in the Permissions tab.'),
        form));
  }

  // ---- Permissions -----------------------------------------------------------
  async function drawPermissions() {
    const [{ permissions }, { users }, { hosts }] = await Promise.all([
      api.get('/api/admin/permissions'), api.get('/api/admin/users'), api.get('/api/admin/hosts')]);
    const subjectType = select([['user', 'Web user'], ['group', 'OIDC group']], 'user');
    const userSel = select(users.map((u) => [u.username, u.username]), users[0]?.username || '');
    const group = h('input', { placeholder: 'e.g. platform-team', hidden: true });
    subjectType.addEventListener('change', () => { userSel.hidden = subjectType.value !== 'user'; group.hidden = subjectType.value !== 'group'; });
    const hostSel = select([['*', '* (all hosts)'], ...hosts.map((x) => [x.name, x.name])], '*');
    const linuxUser = h('input', { value: '*', placeholder: '* or a Linux account' });
    const pattern = h('input', { value: '*', placeholder: 'e.g. web-*' });
    const role = select([['viewer', 'viewer — read status, config and logs'], ['operator', 'operator — viewer + start/stop/restart/reload'], ['admin', 'admin — operator + administration (on * hosts)']], 'viewer');
    const form = h('form', {
      class: 'form-grid',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const payload = { host: hostSel.value, linux_user: linuxUser.value.trim(), unit_pattern: pattern.value.trim(), role: role.value };
        if (subjectType.value === 'user') payload.username = userSel.value;
        else payload.oidc_group = group.value.trim();
        if (await guarded(() => api.post('/api/admin/permissions', payload), 'Permission granted')) drawPermissions();
      },
    }, field('Subject', h('span', { class: 'btn-group' }, subjectType, userSel, group)), field('Host', hostSel), field('Linux user', linuxUser),
    field('Unit pattern (glob)', pattern), field('Role', role),
    h('div', { class: 'wide' }, h('button', { class: 'primary', type: 'submit' }, 'Grant')));

    mount(body,
      h('div', { class: 'card flush' }, table(['Subject', 'Host', 'Linux user', 'Unit pattern', 'Role', 'Created', ''],
        permissions.map((p) => h('tr', {},
          h('td', {}, p.username ? h('span', {}, h('span', { class: 'tag' }, 'user'), ' ', p.username) : h('span', {}, h('span', { class: 'tag' }, 'group'), ' ', p.oidc_group)),
          h('td', {}, p.host),
          h('td', { class: 'mono' }, p.linux_user),
          h('td', { class: 'mono' }, p.unit_pattern),
          h('td', {}, badge(p.role, p.role === 'admin' ? 'warn' : p.role === 'operator' ? 'ok' : 'idle')),
          h('td', {}, formatTimestamp(p.created_at)),
          h('td', {}, h('button', { class: 'small danger', onclick: async () => { if (confirm('Revoke this permission?') && await guarded(() => api.del(`/api/admin/permissions/${p.id}`), 'Permission revoked')) drawPermissions(); } }, 'Revoke')))),
        'No permission defined')),
      h('div', { class: 'card' }, h('h2', {}, 'Grant a permission'),
        h('p', { class: 'muted small' }, 'Daemon reload requires the operator role with unit pattern "*". Administration requires the admin role on all hosts.'),
        form));
  }

  drawTabs();
  await draw();
}
