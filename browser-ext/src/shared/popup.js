import {
  ADMIN_HOST_RE,
  HOSTED_ZONE_RE,
  HOST_PERMISSION_ORIGINS,
  STORAGE_KEYS,
} from "./constants.js";
import { isValidHogmanPort, shouldWarnMultiPenPrePsl } from "./pac.js";
import { describePenDetail } from "./state.js";

// createPopupController isolates popup rendering, storage toggles, and IPC
// against injected DOM + WebExtension APIs so it can be unit-tested in Node
// without browser globals.
export function createPopupController(doc, api) {
  let currentState = null;

  async function sendMessage(msg) {
    try {
      return (await api.runtime.sendMessage(msg)) || {};
    } catch (_) {
      return {};
    }
  }

  async function storageGet(keys) {
    try {
      return (await api.storage.local.get(keys)) || {};
    } catch (_) {
      return {};
    }
  }

  async function storageSet(obj) {
    try {
      await api.storage.local.set(obj);
    } catch (_) {
      // ignore storage errors; load() will reflect current state
    }
  }

  function setControlsDisabled(disabled) {
    for (const el of doc.querySelectorAll(
      "#pen-list input[type=checkbox], #allow-dashboard-toggle, #refresh, #pause, #override-btn, #restore-os-proxy-btn, #perm-btn",
    )) {
      if (disabled) {
        el.dataset.prevDisabled = el.disabled ? "1" : "0";
        el.disabled = true;
      } else {
        if (el.dataset.prevDisabled === "0") {
          // Fresh checkboxes created by render() during an in-flight toggle have
          // prevDisabled === undefined; leave their rendered disabled state intact
          // so squatted/deleted pens are never re-enabled.
          el.disabled = false;
        }
        delete el.dataset.prevDisabled;
      }
    }
  }

  function disableDashboardButton(reason) {
    const dashBtn = getOptionalById("open-dashboard");
    if (!dashBtn) return;
    if (typeof dashBtn.removeAttribute === "function") {
      dashBtn.removeAttribute("href");
      dashBtn.removeAttribute("target");
      dashBtn.removeAttribute("rel");
    }
    delete dashBtn.href;
    delete dashBtn.target;
    delete dashBtn.rel;
    dashBtn.className = "dashboard-btn is-disabled";
    dashBtn.setAttribute("aria-disabled", "true");
    dashBtn.setAttribute("tabindex", "-1");
    dashBtn.title = reason;
  }

  function renderDashboardButton(st) {
    const dashBtn = getOptionalById("open-dashboard");
    const optInRow = getOptionalById("dashboard-opt-in-row");
    const allowToggle = getOptionalById("allow-dashboard-toggle");
    const entries = Array.isArray(st.entries) ? st.entries : [];
    const hasEnabledPen = entries.some((e) =>
      Boolean(e && e.allowedByProfile && !e.squatted && !e.deleted && !e.quarantined),
    );
    const dashboardAllowed =
      Boolean(st.dashboardAllowed) || Boolean(st.allowDashboard) || hasEnabledPen;
    const hasValidAdmin =
      typeof st.adminHost === "string" &&
      ADMIN_HOST_RE.test(st.adminHost) &&
      isValidHogmanPort(st.adminPort);
    if (optInRow && allowToggle) {
      optInRow.hidden = hasEnabledPen || Boolean(st.nativeError || st.proxyError);
      allowToggle.checked = Boolean(st.allowDashboard);
      allowToggle.disabled = Boolean(st.paused || st.nativeError || st.proxyError);
    }
    if (!dashBtn) return;
    const canOpen =
      !st.paused &&
      !st.nativeError &&
      !st.proxyError &&
      !st.conflict &&
      !(st.browser === "firefox" && st.missingHostPermission) &&
      hasValidAdmin &&
      dashboardAllowed;
    if (canOpen) {
      const dashURL = `https://${st.adminHost}/`;
      dashBtn.href = dashURL;
      dashBtn.target = "_blank";
      dashBtn.rel = "noopener noreferrer";
      dashBtn.className = "dashboard-btn";
      dashBtn.setAttribute("aria-disabled", "false");
      if (typeof dashBtn.removeAttribute === "function") {
        dashBtn.removeAttribute("tabindex");
      }
      dashBtn.title = `Open Hogman dashboard (${dashURL})`;
      return;
    }
    let reason = "Start a pen agent to open the dashboard";
    if (st.paused) {
      reason = "Resume Hogman to open the dashboard";
    } else if (st.nativeError) {
      reason = "Hogman native host is not connected";
    } else if (st.proxyError) {
      reason = "Browser proxy settings could not be updated";
    } else if (st.conflict) {
      reason = "Resolve the proxy conflict to open the dashboard";
    } else if (st.browser === "firefox" && st.missingHostPermission) {
      reason = "Grant host permission to open the dashboard";
    } else if (hasValidAdmin && !dashboardAllowed) {
      reason = "Enable a pen or enable the dashboard in this profile";
    }
    disableDashboardButton(reason);
  }

  function renderIPCError() {
    const banner = doc.getElementById("banner");
    const empty = doc.getElementById("empty");
    banner.textContent = "Could not communicate with the Hogman extension background worker. Click Refresh.";
    banner.hidden = false;
    empty.hidden = true;
    disableDashboardButton("Hogman extension background worker is unavailable");
  }

  function getOptionalById(id) {
    try {
      return doc.getElementById(id);
    } catch (_) {
      return null;
    }
  }

  function render(st) {
    currentState = st;
    const banner = doc.getElementById("banner");
    const permRow = doc.getElementById("perm-row");
    const pausedRow = doc.getElementById("paused-row");
    const overrideRow = doc.getElementById("override-row");
    const overrideText = doc.getElementById("override-text");
    const overrideActiveRow = getOptionalById("override-active-row");
    const overrideActiveText = getOptionalById("override-active-text");
    const incognitoRow = doc.getElementById("incognito-row");
    const multiPenWarningRow = getOptionalById("multi-pen-warning");
    const pauseBtn = doc.getElementById("pause");
    const list = doc.getElementById("pen-list");
    const empty = doc.getElementById("empty");

    pauseBtn.textContent = st.paused ? "Resume" : "Pause";

    banner.hidden = true;
    permRow.hidden = !(st.browser === "firefox" && st.missingHostPermission);
    pausedRow.hidden = !st.paused;
    overrideRow.hidden = true;
    if (overrideActiveRow) overrideActiveRow.hidden = true;
    incognitoRow.hidden = !(st.browser === "firefox" && !st.incognitoAllowed);

    if (st.nativeError) {
      banner.textContent = `Could not reach hogman-native-host (${st.nativeError}). Run "hogman browser-setup" in a terminal.`;
      banner.hidden = false;
    } else if (st.proxyError) {
      banner.textContent = `Could not update browser proxy settings (${st.proxyError}).`;
      banner.hidden = false;
    } else if (st.conflict === "other_extension" || st.conflict === "policy") {
      banner.textContent = st.conflictDetail;
      banner.hidden = false;
    } else if (st.conflict === "os_proxy") {
      overrideText.textContent = `A non-Hogman system proxy is active (${st.conflictDetail}). Hogman stepped aside so your OS proxy keeps working; pen names follow that OS proxy until you override it. Overriding bypasses your OS proxy for non-Hogman browsing in this browser profile.`;
      overrideRow.hidden = false;
    } else if (st.browser === "chrome" && st.osProxyConflict && st.allowOSProxyOverride && overrideActiveRow && overrideActiveText) {
      const kind = st.osProxyKind || "non-Hogman OS proxy";
      overrideActiveText.textContent = `Hogman is overriding your system proxy (${kind}) in this browser profile. Non-Hogman browsing bypasses the OS proxy until restored.`;
      overrideActiveRow.hidden = false;
    }

    list.textContent = "";
    renderDashboardButton(st);
    const entries = Array.isArray(st.entries) ? st.entries : [];
    if (multiPenWarningRow) {
      const showMultiPenWarn =
        Boolean(st.multiPenWarning) ||
        shouldWarnMultiPenPrePsl(entries, { pslListed: Boolean(st.pslListed) });
      multiPenWarningRow.hidden = !showMultiPenWarn;
    }
    empty.hidden = entries.length > 0 || Boolean(st.nativeError || st.proxyError);

    for (const e of entries) {
      const li = doc.createElement("li");
      li.className = "pen-item";

      const main = doc.createElement("div");
      main.className = "pen-main";

      const zoneEl = doc.createElement("div");
      zoneEl.className = "pen-zone";
      const canOpenHome =
        !st.paused &&
        !e.v2 &&
        e.routeStatus === "active" &&
        !e.squatted &&
        !e.deleted &&
        !e.quarantined &&
        Boolean(e.allowedByProfile) &&
        typeof e.zone === "string" &&
        HOSTED_ZONE_RE.test(e.zone);
      if (canOpenHome) {
        const homeURL = `https://home.${e.zone}`;
        const link = doc.createElement("a");
        link.className = "pen-link";
        link.href = homeURL;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.title = `Open ${homeURL}`;
        link.textContent = e.zone;
        zoneEl.appendChild(link);
      } else {
        zoneEl.textContent = e.zone;
      }

      const meta = doc.createElement("div");
      meta.className = "pen-meta";

      const pill = doc.createElement("span");
      pill.className = `pill ${e.routeStatus}`;
      pill.textContent = e.routeStatus;
      meta.appendChild(pill);

      const detail = doc.createElement("span");
      detail.textContent = describePenDetail(e);
      meta.appendChild(detail);

      main.appendChild(zoneEl);
      main.appendChild(meta);

      const toggle = doc.createElement("input");
      toggle.type = "checkbox";
      toggle.checked = Boolean(e.allowedByProfile) && !e.deleted && !e.quarantined;
      toggle.disabled = Boolean(e.squatted || e.deleted || e.quarantined);
      toggle.title = `Allow ${e.zone} in this browser profile`;
      toggle.setAttribute("aria-label", `Allow ${e.zone} in this browser profile`);
      toggle.onchange = async () => {
        setControlsDisabled(true);
        try {
          const prefs = await storageGet([STORAGE_KEYS.enabledZones]);
          const enabled = { ...(prefs[STORAGE_KEYS.enabledZones] || {}) };
          if (toggle.checked) enabled[e.zone] = true;
          else delete enabled[e.zone];
          await storageSet({ [STORAGE_KEYS.enabledZones]: enabled });
          await load();
        } finally {
          setControlsDisabled(false);
        }
      };

      li.appendChild(main);
      li.appendChild(toggle);
      list.appendChild(li);
    }
  }

  async function withDisabledControls(fn) {
    setControlsDisabled(true);
    try {
      await fn();
    } finally {
      setControlsDisabled(false);
    }
  }

  async function load() {
    const resp = await sendMessage({ type: "get_state" });
    if (resp && resp.state) render(resp.state);
    else renderIPCError();
  }

  doc.getElementById("refresh").onclick = () =>
    withDisabledControls(async () => {
      const resp = await sendMessage({ type: "refresh" });
      if (resp && resp.state) render(resp.state);
      else renderIPCError();
    });

  doc.getElementById("pause").onclick = () =>
    withDisabledControls(async () => {
      if (!currentState) return;
      await storageSet({ [STORAGE_KEYS.paused]: !currentState.paused });
      await load();
    });

  doc.getElementById("override-btn").onclick = () =>
    withDisabledControls(async () => {
      await storageSet({ [STORAGE_KEYS.allowOSProxyOverride]: true });
      await load();
    });

  const allowDashboardToggle = getOptionalById("allow-dashboard-toggle");
  if (allowDashboardToggle) {
    allowDashboardToggle.onchange = () =>
      withDisabledControls(async () => {
        await storageSet({ [STORAGE_KEYS.allowDashboard]: Boolean(allowDashboardToggle.checked) });
        await load();
      });
  }

  const restoreBtn = getOptionalById("restore-os-proxy-btn");
  if (restoreBtn) {
    restoreBtn.onclick = () =>
      withDisabledControls(async () => {
        await storageSet({ [STORAGE_KEYS.allowOSProxyOverride]: false });
        await load();
      });
  }

  doc.getElementById("perm-btn").onclick = () =>
    withDisabledControls(async () => {
      if (api.permissions && typeof api.permissions.request === "function") {
        try {
          await api.permissions.request({ origins: [...HOST_PERMISSION_ORIGINS] });
        } catch (_) {
          // ignore rejection; load() will reflect current permission state
        }
      }
      await load();
    });

  if (api.runtime?.onMessage && typeof api.runtime.onMessage.addListener === "function") {
    api.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "state_updated" && msg.state) {
        render(msg.state);
      }
    });
  }

  return { load, render, setControlsDisabled };
}

if (typeof document !== "undefined") {
  const api = typeof browser !== "undefined" ? browser : chrome;
  createPopupController(document, api).load();
}
