import { api } from '../api.js';
import { h, mount, field } from '../dom.js';

export async function render({ main, route, onLogin }) {
  const cfg = await api.get('/api/auth/config');
  const error = h('div', { class: 'alert bad', hidden: !route.query.error }, route.query.error || '');
  const username = h('input', { name: 'username', autocomplete: 'username', required: true, autofocus: true });
  const password = h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const submit = h('button', { class: 'primary', type: 'submit' }, 'Sign in');

  const form = h('form', {
    onsubmit: async (ev) => {
      ev.preventDefault();
      submit.disabled = true;
      error.hidden = true;
      try {
        await api.post('/api/auth/login', { username: username.value, password: password.value });
        await onLogin();
      } catch (e) {
        error.textContent = e.message;
        error.hidden = false;
      } finally {
        submit.disabled = false;
      }
    },
  }, field('Username', username), field('Password', password), submit);

  mount(main, h('div', { class: 'login-wrap' },
    h('div', { class: 'card login-card' },
      h('div', { class: 'brand' }, h('img', { src: 'favicon.svg', alt: '', width: 28, height: 28 }), 'QuadFleet'),
      h('p', { class: 'muted small center' }, 'Podman Quadlet fleet manager'),
      error,
      cfg.local_enabled && form,
      cfg.local_enabled && cfg.oidc_enabled && h('div', { class: 'divider' }, 'or'),
      cfg.oidc_enabled && h('a', { class: 'btn center', href: '/api/auth/oidc/login' }, 'Sign in with SSO'))));
}
