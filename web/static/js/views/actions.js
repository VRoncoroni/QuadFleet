// Shared lifecycle action helpers.
import { api } from '../api.js';
import { toast } from '../dom.js';

export async function runAction(host, user, unit, action) {
  if ((action === 'stop' || action === 'restart') &&
      !window.confirm(`${action[0].toUpperCase()}${action.slice(1)} ${unit} on ${host} (${user})?`)) {
    return null;
  }
  try {
    const res = await api.post(`${api.unitPath(host, user, unit)}/action`, { action });
    const st = res.unit ? ` → ${res.unit.active_state}/${res.unit.sub_state}` : '';
    toast(`${action} ${unit}: done${st}`, 'ok');
    return res;
  } catch (e) {
    toast(`${action} ${unit} failed: ${e.message}`, 'bad');
    return null;
  }
}

export async function daemonReload(host, user) {
  if (!window.confirm(`Run "systemctl --user daemon-reload" for ${user} on ${host}?`)) return null;
  try {
    const res = await api.post(`${api.unitPath(host, user)}/daemon-reload`);
    toast(`daemon-reload for ${user}@${host}: done`, 'ok');
    return res;
  } catch (e) {
    toast(`daemon-reload failed: ${e.message}`, 'bad');
    return null;
  }
}
