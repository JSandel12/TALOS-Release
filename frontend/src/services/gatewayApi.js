/**
 * TALOS Gateway API & WebSocket Client.
 * Uses same-origin proxy on Vite (:5173) and Docker Nginx (:3000), or custom URL if configured.
 */

const LS_ADMIN_KEY = 'talos_admin_key';
const LS_PROXY_URL = 'talos_proxy_url';

export const getCustomProxyUrl = () => {
  if (typeof window !== 'undefined' && window.localStorage) {
    return (window.localStorage.getItem(LS_PROXY_URL) || '').trim().replace(/\/+$/, '');
  }
  return '';
};

export const setCustomProxyUrl = (url) => {
  if (typeof window !== 'undefined' && window.localStorage) {
    const clean = (url || '').trim().replace(/\/+$/, '');
    if (clean) window.localStorage.setItem(LS_PROXY_URL, clean);
    else window.localStorage.removeItem(LS_PROXY_URL);
  }
};

export const getApiBase = () => {
  const custom = getCustomProxyUrl();
  if (custom) return custom;
  if (typeof import.meta !== 'undefined' && import.meta.env?.VITE_PROXY_URL) {
    return import.meta.env.VITE_PROXY_URL.replace(/\/+$/, '');
  }
  if (typeof window !== 'undefined' && window.location?.protocol?.startsWith('http')) {
    if (window.location.port === '3000' || window.location.port === '5173') {
      return '';
    }
    const port = import.meta.env?.VITE_PROXY_PORT || '8080';
    return `${window.location.protocol}//${window.location.hostname}:${port}`;
  }
  return 'http://127.0.0.1:8080';
};

export const getWsUrl = () => {
  const base = getApiBase();
  if (base) {
    return `${base.replace(/^http/, 'ws')}/ws/telemetry`;
  }
  if (typeof window !== 'undefined' && window.location) {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/ws/telemetry`;
  }
  return 'ws://127.0.0.1:8080/ws/telemetry';
};

export const getAdminKey = () => {
  if (typeof window !== 'undefined' && window.localStorage) {
    const stored = window.localStorage.getItem(LS_ADMIN_KEY);
    if (stored !== null && stored !== '') return stored;
  }
  if (typeof import.meta !== 'undefined' && import.meta.env?.VITE_ADMIN_KEY) {
    return import.meta.env.VITE_ADMIN_KEY;
  }
  return 'change-me-in-production';
};

export const setAdminKey = (key) => {
  if (typeof window !== 'undefined' && window.localStorage) {
    const clean = (key || '').trim();
    if (clean) window.localStorage.setItem(LS_ADMIN_KEY, clean);
    else window.localStorage.removeItem(LS_ADMIN_KEY);
  }
};

function authHeaders(extra = {}) {
  const headers = { 'Content-Type': 'application/json', ...extra };
  const adminKey = getAdminKey();
  if (adminKey) {
    headers['Authorization'] = `Bearer ${adminKey}`;
    headers['X-Admin-Key'] = adminKey;
  }
  return headers;
}

export class GatewayService {
  constructor(onMessage, onStatusChange) {
    this.onMessage = onMessage;
    this.onStatusChange = onStatusChange;
    this.ws = null;
    this.reconnectTimer = null;
    this.isConnected = false;
    this.isClosedManually = false;
  }

  connect() {
    this.isClosedManually = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this._cleanupSocket();

    try {
      const wsBase = getWsUrl();
      const adminKey = getAdminKey();
      const url = adminKey ? `${wsBase}?token=${encodeURIComponent(adminKey)}` : wsBase;
      this.ws = new WebSocket(url);

      this.ws.onopen = () => {
        this.isConnected = true;
        this.onStatusChange?.('ws');
      };

      this.ws.onclose = () => {
        this.isConnected = false;
        this.onStatusChange?.('offline');
        this._scheduleReconnect();
      };

      this.ws.onerror = () => {
        this.isConnected = false;
        this._scheduleReconnect();
      };

      this.ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          this.onMessage?.(data);
        } catch {
          // ignore malformed frames
        }
      };
    } catch {
      this.isConnected = false;
      this.onStatusChange?.('offline');
      this._scheduleReconnect();
    }
  }

  _cleanupSocket() {
    if (this.ws) {
      try {
        this.ws.onopen = null;
        this.ws.onclose = null;
        this.ws.onerror = null;
        this.ws.onmessage = null;
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
  }

  _scheduleReconnect() {
    if (!this.isClosedManually && !this.reconnectTimer) {
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, 2500);
    }
  }

  disconnect() {
    this.isClosedManually = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this._cleanupSocket();
    this.isConnected = false;
  }

  async fetchHealth() {
    try {
      const res = await fetch(`${getApiBase()}/healthz`);
      if (!res.ok) return null;
      const ct = res.headers.get('content-type') || '';
      if (!ct.includes('application/json')) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  async fetchHistory(limit = 500) {
    try {
      const res = await fetch(`${getApiBase()}/api/telemetry/history?limit=${limit}`, {
        headers: authHeaders(),
      });
      if (!res.ok) return { error: `HTTP ${res.status}`, status: res.status };
      return await res.json();
    } catch (err) {
      return { error: err.message };
    }
  }

  async setFirewallMode(mode) {
    try {
      const res = await fetch(`${getApiBase()}/api/mode`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ mode }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { error: data.error || `HTTP ${res.status}` };
      return data;
    } catch (err) {
      return { error: err.message };
    }
  }

  async simulateToolCall({ tool_name, arguments: args, user_goal = '', session_id = '', observation_text = '' }) {
    try {
      const res = await fetch(`${getApiBase()}/api/simulate`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          tool_name,
          arguments: typeof args === 'string' ? args : JSON.stringify(args),
          user_goal,
          session_id,
          observation_text,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { error: data.error || `HTTP ${res.status}` };
      return data;
    } catch (err) {
      return { error: err.message };
    }
  }

  async inspectToolReturn({ session_id, tool_name = 'read_file', content }) {
    try {
      const res = await fetch(`${getApiBase()}/api/tool_return`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ session_id, tool_name, content }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { error: data.error || `HTTP ${res.status}` };
      return data;
    } catch (err) {
      return { error: err.message };
    }
  }

  async fetchConfig() {
    try {
      const res = await fetch(`${getApiBase()}/api/gateway/config`, {
        headers: authHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { error: data.error || `HTTP ${res.status}`, status: res.status };
      return data;
    } catch (err) {
      return { error: err.message };
    }
  }

  async updateConfig(patch) {
    try {
      const res = await fetch(`${getApiBase()}/api/gateway/config`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify(patch),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { error: data.error || `HTTP ${res.status}` };
      return data;
    } catch (err) {
      return { error: err.message };
    }
  }
}
