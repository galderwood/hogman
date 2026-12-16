import { createApiClient } from './js/api.js';
import { renderBillingBanner } from './js/billing.js';
import { renderDirectory, resolveScopedZone } from './js/directory.js';
import { buildDashboardURL, showErrorIn } from './js/dom.js';
import { applyWorkTheme } from './js/theme.js';

function isWorkTheme(me) {
  return Boolean(me && ((me.network && me.network.theme === 'work') || me.theme === 'work'));
}

function isDocHidden(doc) {
  return Boolean(doc && (doc.hidden === true || doc.visibilityState === 'hidden'));
}

export function initPortal({
  doc = document,
  win = typeof window !== 'undefined' ? window : null,
  fetchFn = fetch,
  clipboard = navigator.clipboard,
  navigate = url => { location.href = url; },
  setTimeoutFn = (fn, ms) => setTimeout(fn, ms),
  clearTimeoutFn = id => clearTimeout(id),
  nowFn = () => Date.now(),
  autoRefreshIntervalMs = 15000,
  autoRefreshMaxIntervalMs = 120000,
  autoRefreshMinGapMs = 2000,
} = {}) {
  const $ = id => doc.getElementById(id);
  const api = createApiClient(fetchFn);

  let me = null;
  let dashboardURL = '';
  let isWork = false;
  let workApplied = false;
  let lastDirectoryJSON = null;
  let autoRefreshActive = false;
  let autoRefreshTimer = null;
  let autoRefreshInFlight = false;
  let lastAutoRefreshAt = 0;
  let consecutivePollFailures = 0;

  const setDashboardLinks = url => {
    const valid = Boolean(url);
    for (const id of ['open-dashboard-link', 'sites-empty-dashboard']) {
      const link = $(id);
      if (!link) continue;
      if (valid) {
        link.href = url;
        link.hidden = false;
      } else {
        if (typeof link.removeAttribute === 'function') link.removeAttribute('href');
        else link.href = '';
        link.hidden = true;
      }
    }
    const emptyHint = $('sites-empty-hint');
    if (emptyHint) emptyHint.hidden = !valid;
  };

  const renderProfile = () => {
    if (isWorkTheme(me)) {
      isWork = true;
      if (!workApplied) {
        workApplied = true;
        applyWorkTheme(doc);
      }
    }
    const handle = me.member && me.member.handle ? String(me.member.handle) : '';
    const deviceName = me.this_device && me.this_device.name ? String(me.this_device.name) : '';
    if ($('hello')) {
      if (handle) {
        $('hello').textContent = isWork ? `Signed in as ${handle}` : `You're in, ${handle}.`;
      } else {
        $('hello').textContent = isWork ? 'Connected.' : "You're in.";
      }
    }
    if ($('whoami')) {
      $('whoami').textContent = handle && deviceName
        ? `${handle} \u00b7 ${deviceName}`
        : (handle || deviceName || '');
    }
    const effectiveZone = resolveScopedZone(doc, me && me.zone, win);
    if (doc.querySelectorAll && effectiveZone) {
      doc.querySelectorAll('.zone').forEach(node => { node.textContent = effectiveZone; });
    }
    const renewOnly = Boolean(me.billing && me.billing.state === 'renew_only');
    dashboardURL = renewOnly ? '' : buildDashboardURL(me.dashboard_host, effectiveZone);
    setDashboardLinks(dashboardURL);
  };

  const fetchPortShares = async () => {
    try {
      const raw = await api('GET', '/port-shares');
      if (Array.isArray(raw)) return raw;
      if (raw && Array.isArray(raw.port_shares)) return raw.port_shares;
      return [];
    } catch (err) {
      if (err && (err.status === 401 || err.status === 403)) throw err;
      if (err && (err.status === 404 || err.status === 405 || err.status === 501)) return [];
      return [];
    }
  };

  const loadDirectory = async ({ force = true } = {}) => {
    const [sites, portShares] = await Promise.all([
      api('GET', '/directory'),
      fetchPortShares(),
    ]);
    const list = Array.isArray(sites) ? sites : [];
    const psList = Array.isArray(portShares) ? portShares : [];
    const snap = JSON.stringify({ sites: list, portShares: psList });
    if (!force && snap === lastDirectoryJSON) {
      if ($('sites-err')) $('sites-err').hidden = true;
      return false;
    }
    lastDirectoryJSON = snap;
    const rawZone = me && me.zone ? String(me.zone).trim() : '';
    renderDirectory(doc, list, {
      clipboard,
      nowMs: nowFn(),
      zone: rawZone,
      win,
      portShares: psList,
      dashboardURL,
    });
    return true;
  };

  const nextRefreshDelayMs = () => {
    if (autoRefreshIntervalMs <= 0) return 0;
    const mult = consecutivePollFailures > 0 ? Math.pow(2, consecutivePollFailures) : 1;
    return Math.min(autoRefreshIntervalMs * mult, Math.max(autoRefreshIntervalMs, autoRefreshMaxIntervalMs));
  };

  const clearScheduledRefresh = () => {
    if (autoRefreshTimer != null) {
      clearTimeoutFn(autoRefreshTimer);
      autoRefreshTimer = null;
    }
  };

  const scheduleNextRefresh = () => {
    clearScheduledRefresh();
    if (!autoRefreshActive || isDocHidden(doc)) return;
    const delay = nextRefreshDelayMs();
    if (delay <= 0) return;
    autoRefreshTimer = setTimeoutFn(() => {
      autoRefreshTimer = null;
      return refreshInBackground({ respectGap: false });
    }, delay);
  };

  const refreshInBackground = async ({ respectGap = true } = {}) => {
    if (!autoRefreshActive || autoRefreshInFlight) return;
    if (isDocHidden(doc)) {
      clearScheduledRefresh();
      return;
    }
    if (me && me.billing && me.billing.state === 'renew_only') return;
    const now = nowFn();
    if (respectGap && lastAutoRefreshAt > 0 && now - lastAutoRefreshAt < autoRefreshMinGapMs) {
      scheduleNextRefresh();
      return;
    }
    clearScheduledRefresh();
    autoRefreshInFlight = true;
    lastAutoRefreshAt = now;
    try {
      await loadDirectory({ force: false });
      consecutivePollFailures = 0;
    } catch (err) {
      if (err && (err.status === 401 || err.status === 403)) {
        if ($('whoami')) $('whoami').textContent = 'Access ended: ' + (err.message || 'reconnect or rejoin the pen.');
        if ($('sites')) $('sites').hidden = false;
        showErrorIn(doc, 'sites-err', err);
        destroy();
        return;
      }
      consecutivePollFailures++;
      if (consecutivePollFailures >= 2) {
        if ($('sites')) $('sites').hidden = false;
        showErrorIn(doc, 'sites-err', err);
      }
    } finally {
      autoRefreshInFlight = false;
      if (autoRefreshActive && !isDocHidden(doc)) {
        scheduleNextRefresh();
      }
    }
  };

  const onVisibilityChange = () => {
    if (isDocHidden(doc)) {
      clearScheduledRefresh();
    } else {
      refreshInBackground({ respectGap: true });
    }
  };
  const onWindowFocus = () => {
    refreshInBackground({ respectGap: true });
  };
  const onPageHide = ev => {
    if (!ev || !ev.persisted) destroy();
  };
  const onPageShow = ev => {
    if (ev && ev.persisted) {
      startAutoRefresh();
      refreshInBackground({ respectGap: true });
    }
  };

  const startAutoRefresh = () => {
    if (autoRefreshActive) return;
    autoRefreshActive = true;
    lastAutoRefreshAt = nowFn();
    if (doc.addEventListener) {
      doc.addEventListener('visibilitychange', onVisibilityChange);
    }
    if (win && win.addEventListener) {
      win.addEventListener('focus', onWindowFocus);
      win.addEventListener('pagehide', onPageHide);
      win.addEventListener('pageshow', onPageShow);
    }
    scheduleNextRefresh();
  };

  const destroy = () => {
    clearScheduledRefresh();
    if (!autoRefreshActive) return;
    autoRefreshActive = false;
    if (doc.removeEventListener) {
      doc.removeEventListener('visibilitychange', onVisibilityChange);
    }
    if (win && win.removeEventListener) {
      win.removeEventListener('focus', onWindowFocus);
      win.removeEventListener('pagehide', onPageHide);
      win.removeEventListener('pageshow', onPageShow);
    }
  };

  async function load() {
    try {
      me = await api('GET', '/me');
      renderProfile();
      renderBillingBanner({ doc, api, navigate, now: nowFn }, me, me.billing);
    } catch (e) {
      if ($('whoami')) $('whoami').textContent = 'Could not load your details: ' + e.message;
      if ($('sites')) $('sites').hidden = false;
      showErrorIn(doc, 'sites-err', e);
      setDashboardLinks('');
      return;
    }
    if (me.billing && me.billing.state === 'renew_only') {
      if ($('sites')) $('sites').hidden = true;
      if ($('port-shares')) $('port-shares').hidden = true;
      if ($('port-shares-grid')) $('port-shares-grid').replaceChildren();
      if ($('subpen-sections')) {
        $('subpen-sections').replaceChildren();
        $('subpen-sections').hidden = true;
      }
      destroy();
      return;
    }
    try {
      await loadDirectory({ force: true });
      consecutivePollFailures = 0;
    } catch (e) {
      if ($('sites')) $('sites').hidden = false;
      showErrorIn(doc, 'sites-err', e);
      if (e && (e.status === 401 || e.status === 403)) {
        return;
      }
      consecutivePollFailures = 1;
    }
    startAutoRefresh();
  }

  return {
    load,
    refreshInBackground,
    destroy,
  };
}

if (typeof document !== 'undefined') {
  initPortal().load();
}
