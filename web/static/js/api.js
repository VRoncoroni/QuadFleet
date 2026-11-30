// REST client of the control plane.
export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export class Api {
  constructor() {
    this.csrf = '';
    this.onUnauthenticated = () => {};
  }

  async request(method, path, body) {
    const opts = { method, headers: {}, credentials: 'same-origin' };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    if (method !== 'GET' && this.csrf) opts.headers['X-CSRF-Token'] = this.csrf;
    let resp;
    try {
      resp = await fetch(path, opts);
    } catch (e) {
      throw new ApiError(0, 'network', `Network error: ${e.message}`);
    }
    let data = null;
    const text = await resp.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { error: text };
      }
    }
    if (!resp.ok) {
      if (resp.status === 401 && path !== '/api/auth/login') this.onUnauthenticated();
      throw new ApiError(resp.status, data?.code || 'error', data?.error || resp.statusText);
    }
    return data;
  }

  get(path) { return this.request('GET', path); }
  post(path, body) { return this.request('POST', path, body ?? {}); }
  put(path, body) { return this.request('PUT', path, body); }
  del(path) { return this.request('DELETE', path); }

  unitPath(host, user, unit = '') {
    const base = `/api/hosts/${encodeURIComponent(host)}/users/${encodeURIComponent(user)}`;
    return unit ? `${base}/units/${encodeURIComponent(unit)}` : base;
  }
}

export const api = new Api();
