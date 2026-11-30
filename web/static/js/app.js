import { api } from './api.js';
import { h, mount } from './dom.js';
import { parseRoute } from './util.js';
import * as login from './views/login.js';
import * as dashboard from './views/dashboard.js';
import * as unit from './views/unit.js';
import * as audit from './views/audit.js';
import * as admin from './views/admin.js';

const views = { login, dashboard, unit, audit, admin };
const state = { me: null, cleanup: null };

api.onUnauthenticated = () => {
  state.me = null;
  if (!location.hash.startsWith('#/login')) location.hash = '#/login';
};

async function loadMe() {
  try {
    state.me = await api.get('/api/auth/me');
    api.csrf = state.me.csrf_token;
  } catch {
    state.me = null;
  }
}

function renderChrome(route) {
  const bar = document.getElementById('topbar');
  if (!state.me) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  const link = (name, label) => h('a', { href: `#/${name === 'dashboard' ? '' : name}`, class: route.name === name ? 'active' : '' }, label);
  mount(document.getElementById('nav'),
    link('dashboard', 'Dashboard'),
    state.me.is_admin && link('audit', 'Audit log'),
    state.me.is_admin && link('admin', 'Administration'));
  mount(document.getElementById('user'),
    h('span', { title: (state.me.groups || []).join(', ') }, state.me.display_name || state.me.username),
    h('span', { class: 'tag' }, state.me.auth_source),
    h('button', { class: 'small', onclick: logout }, 'Sign out'));
}

async function logout() {
  try {
    await api.post('/api/auth/logout');
  } finally {
    state.me = null;
    location.hash = '#/login';
  }
}

async function route() {
  if (state.cleanup) {
    state.cleanup();
    state.cleanup = null;
  }
  const r = parseRoute(location.hash);
  if (!state.me && r.name !== 'login') await loadMe();
  if (!state.me && r.name !== 'login') {
    location.hash = '#/login';
    return;
  }
  if (state.me && r.name === 'login') {
    location.hash = '#/';
    return;
  }
  const view = views[r.name] || dashboard;
  renderChrome(r);
  const main = document.getElementById('main');
  if ((r.name === 'audit' || r.name === 'admin') && !state.me.is_admin) {
    mount(main, h('div', { class: 'alert bad' }, 'Administrator role required.'));
    return;
  }
  try {
    const cleanup = await view.render({ main, route: r, me: state.me, onLogin: async () => { await loadMe(); location.hash = '#/'; } });
    if (typeof cleanup === 'function') state.cleanup = cleanup;
  } catch (e) {
    mount(main, h('div', { class: 'alert bad' }, e.message || String(e)));
  }
}

window.addEventListener('hashchange', route);
route();
