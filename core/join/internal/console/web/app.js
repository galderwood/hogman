(function () {
  "use strict";

  const SESSION_STORAGE_KEY = "hogman_console_session_v1";

  const state = {
    mode: "",
    bearerToken: "",
    csrfToken: "",
    overview: null,
    serversFilter: "known",
    selectedServer: null,
    folderRoot: "",
    folderPath: "",
    folderParent: "",
    folderOpenFromShare: false,
    pendingSharePayload: null,
    requiredDangerToken: "",
  };

  const els = {
    modeLabel: document.getElementById("console-mode-label"),
    hostMeta: document.getElementById("host-meta"),
    authCallerPill: document.getElementById("auth-caller-pill"),
    statPens: document.getElementById("stat-pens"),
    statShares: document.getElementById("stat-shares"),
    refreshBtn: document.getElementById("refresh-btn"),
    authBanner: document.getElementById("auth-banner"),
    actionBanner: document.getElementById("action-banner"),
    toast: document.getElementById("toast"),
    consoleRouteSlot: document.getElementById("console-route-slot"),
    sharesList: document.getElementById("shares-list"),
    serversFilterKnown: document.getElementById("servers-filter-known"),
    serversFilterAll: document.getElementById("servers-filter-all"),
    serverCount: document.getElementById("server-count"),
    serversList: document.getElementById("servers-list"),
    pensList: document.getElementById("pens-list"),
    shareFolderBtn: document.getElementById("share-folder-btn"),
    shareCustomBtn: document.getElementById("share-custom-btn"),
    connectPenBtn: document.getElementById("connect-pen-btn"),

    // Share modal
    shareModal: document.getElementById("share-modal"),
    shareModalTitle: document.getElementById("share-modal-title"),
    shareModalClose: document.getElementById("share-modal-close"),
    shareForm: document.getElementById("share-form"),
    shareLanWarning: document.getElementById("share-lan-warning"),
    shareLanWarningText: document.getElementById("share-lan-warning-text"),
    shareTarget: document.getElementById("share-target"),
    openFolderPickerBtn: document.getElementById("open-folder-picker-btn"),
    sharePen: document.getElementById("share-pen"),
    destPenEmpty: document.getElementById("dest-pen-empty"),
    shareNameField: document.getElementById("share-name-field"),
    shareName: document.getElementById("share-name"),
    shareUrlPreview: document.getElementById("share-url-preview"),
    shareNote: document.getElementById("share-note"),
    sharePrivateName: document.getElementById("share-private-name"),
    shareUnlistedRow: document.getElementById("share-unlisted-row"),
    shareUnlisted: document.getElementById("share-unlisted"),
    shareUnlistedNote: document.getElementById("share-unlisted-note"),
    shareIdentityHeaders: document.getElementById("share-identity-headers"),
    shareError: document.getElementById("share-error"),
    shareCancelBtn: document.getElementById("share-cancel-btn"),
    shareSubmitBtn: document.getElementById("share-submit-btn"),

    // Dangerous target modal
    dangerModal: document.getElementById("danger-modal"),
    dangerModalClose: document.getElementById("danger-modal-close"),
    dangerForm: document.getElementById("danger-form"),
    dangerReasonText: document.getElementById("danger-reason-text"),
    dangerTokenLabel: document.getElementById("danger-token-label"),
    dangerConfirmInput: document.getElementById("danger-confirm-input"),
    dangerCancelBtn: document.getElementById("danger-cancel-btn"),
    dangerSubmitBtn: document.getElementById("danger-submit-btn"),

    // Folder picker modal
    folderModal: document.getElementById("folder-modal"),
    folderModalClose: document.getElementById("folder-modal-close"),
    folderShortcuts: document.getElementById("folder-shortcuts"),
    folderUpBtn: document.getElementById("folder-up-btn"),
    folderCurrentPath: document.getElementById("folder-current-path"),
    folderFileCount: document.getElementById("folder-file-count"),
    folderRootHint: document.getElementById("folder-root-hint"),
    folderError: document.getElementById("folder-error"),
    folderList: document.getElementById("folder-list"),
    folderCancelBtn: document.getElementById("folder-cancel-btn"),
    folderSelectBtn: document.getElementById("folder-select-btn"),

    // Connect pen modal
    connectPenModal: document.getElementById("connect-pen-modal"),
    connectPenClose: document.getElementById("connect-pen-close"),
    connectPenForm: document.getElementById("connect-pen-form"),
    connectPenCode: document.getElementById("connect-pen-code"),
    connectPenError: document.getElementById("connect-pen-error"),
    connectPenCancel: document.getElementById("connect-pen-cancel"),
    connectPenSubmit: document.getElementById("connect-pen-submit"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  let toastTimer = null;
  function showToast(msg, isError) {
    els.toast.textContent = msg;
    els.toast.classList.toggle("toast-error", !!isError);
    els.toast.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      els.toast.hidden = true;
    }, 5500);
  }

  function makeBadge(kind, text, withDot) {
    const b = el("span", "badge badge-" + kind);
    if (withDot) b.appendChild(el("span", "dot"));
    b.appendChild(document.createTextNode(text));
    return b;
  }

  function safeHttpsURL(raw) {
    if (typeof raw !== "string" || !raw) return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "https:") return null;
      return parsed.href;
    } catch (_err) {
      return null;
    }
  }

  function makeSafeHttpsLink(className, text, rawURL) {
    const safe = safeHttpsURL(rawURL);
    if (!safe) return null;
    const a = el("a", className, text);
    a.href = safe;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }

  function makeCopyButton(textToCopy) {
    const btn = el("button", "btn btn-secondary btn-sm", "Copy");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(textToCopy);
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = "Copy";
        }, 1800);
      } catch (_err) {
        showToast("Copy failed; select the command manually.", true);
      }
    });
    return btn;
  }

  function addActionNotice(kind, title, body, cmdText) {
    const box = el("div", "callout callout-" + kind);
    const head = el("div", "callout-head");
    head.appendChild(el("strong", "", title));
    const dismissBtn = el("button", "btn btn-secondary btn-sm", "Dismiss");
    dismissBtn.type = "button";
    dismissBtn.addEventListener("click", () => {
      box.remove();
      if (!els.actionBanner.childNodes.length) {
        els.actionBanner.hidden = true;
      }
    });
    head.appendChild(dismissBtn);
    box.appendChild(head);
    if (body) box.appendChild(el("p", "", body));
    if (cmdText) {
      const row = el("div", "cmd-row");
      row.appendChild(el("code", "", cmdText));
      row.appendChild(makeCopyButton(cmdText));
      box.appendChild(row);
    }
    els.actionBanner.prepend(box);
    els.actionBanner.hidden = false;
  }

  function buildAuthHeaders(isPost) {
    const headers = {};
    if (isPost) {
      headers["Content-Type"] = "application/json";
    }
    if (state.mode === "local" && state.bearerToken) {
      headers["Authorization"] = "Bearer " + state.bearerToken;
      headers["X-Hogman-CSRF"] = state.csrfToken;
    } else if (isPost && state.mode === "remote") {
      headers["X-Console-CSRF"] = "1";
    }
    return headers;
  }

  async function apiGet(path) {
    const res = await fetch(path, {
      method: "GET",
      credentials: "omit",
      headers: buildAuthHeaders(false),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "Request failed (" + res.status + ")");
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "omit",
      headers: buildAuthHeaders(true),
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "Request failed (" + res.status + ")");
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function extractHashLaunchToken() {
    const raw = window.location.hash || "";
    if (!raw.startsWith("#")) return "";
    const params = new URLSearchParams(raw.slice(1));
    const tok = (params.get("t") || "").trim();
    if (tok) {
      try {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      } catch (_err) {
        window.location.hash = "";
      }
    }
    return tok;
  }

  function loadStoredSession() {
    try {
      const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.token && parsed.csrfToken) {
        return parsed;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  function saveStoredSession(token, csrfToken) {
    try {
      window.sessionStorage.setItem(
        SESSION_STORAGE_KEY,
        JSON.stringify({ token: token, csrfToken: csrfToken })
      );
    } catch (_err) {
      // Keep session tokens in memory if sessionStorage is unavailable.
    }
  }

  function clearStoredSession() {
    state.bearerToken = "";
    state.csrfToken = "";
    try {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch (_err) {
      // Ignore storage cleanup errors.
    }
  }

  async function exchangeLaunchToken(launchToken) {
    const res = await fetch("/api/auth", {
      method: "POST",
      credentials: "omit",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: launchToken }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || "Authentication failed (" + res.status + ")");
    }
    state.mode = "local";
    state.bearerToken = data.token || "";
    state.csrfToken = data.csrf_token || "";
    saveStoredSession(state.bearerToken, state.csrfToken);
  }

  function renderConsoleRoute(overview) {
    els.consoleRouteSlot.replaceChildren();
    const pens = overview.pens || [];
    const primary = pens.find((p) => p.console_enabled && p.console_fqdn);
    if (!primary) return;

    const card = el("div", "row-card row-card-protected");
    const main = el("div", "row-main");
    const left = el("div", "row-left");
    const titleLine = el("div", "row-title-line");

    titleLine.appendChild(el("span", "row-title", "Machine console"));
    titleLine.appendChild(makeBadge("gold", primary.short_name || primary.zone, false));
    titleLine.appendChild(makeBadge("green", "Protected · Cannot be stopped here", true));
    if (primary.pen_locked) {
      titleLine.appendChild(makeBadge("gold", "Pen Lock verified", false));
    }
    titleLine.appendChild(makeBadge("muted", "Unlisted", false));
    left.appendChild(titleLine);

    const meta = el("div", "row-meta");
    meta.appendChild(el("code", "", "https://" + primary.console_fqdn));
    if (primary.console_site_sas) {
      meta.appendChild(el("span", "", "Site SAS: "));
      meta.appendChild(el("code", "", primary.console_site_sas));
    }
    left.appendChild(meta);

    if (overview.unlisted_note) {
      left.appendChild(el("div", "unlisted-note", overview.unlisted_note));
    }

    const right = el("div", "row-right");
    const openA = makeSafeHttpsLink("btn btn-secondary btn-sm", "Open ↗", "https://" + primary.console_fqdn);
    if (openA) right.appendChild(openA);

    main.appendChild(left);
    main.appendChild(right);
    card.appendChild(main);
    els.consoleRouteSlot.appendChild(card);
  }

  function renderShares(shares, unlistedNote) {
    els.sharesList.replaceChildren();
    if (!shares.length) {
      els.sharesList.appendChild(
        el("div", "empty-state", "No app or folder shares yet. Pick a running server below or click '+ Share a folder'.")
      );
      return;
    }

    shares.forEach((sh) => {
      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      const displayTitle = sh.note && sh.private ? sh.note : (sh.name || sh.fqdn);
      titleLine.appendChild(el("span", "row-title", displayTitle));
      titleLine.appendChild(makeBadge("gold", sh.pen_short || sh.zone, false));
      if (sh.private) titleLine.appendChild(makeBadge("muted", "Private name", false));
      if (sh.unlisted) titleLine.appendChild(makeBadge("muted", "Unlisted", false));

      if (sh.folder) {
        titleLine.appendChild(makeBadge("green", "Direct folder (no local port)", true));
      } else if (sh.target_exposure === "loopback") {
        titleLine.appendChild(makeBadge("green", "Loopback only (127.0.0.1)", true));
      } else if (sh.target_exposure === "lan") {
        const addrs = (sh.target_bind_addrs && sh.target_bind_addrs.length)
          ? sh.target_bind_addrs.join(", ")
          : "*:" + sh.target_port;
        titleLine.appendChild(makeBadge("amber", "Open on Wi-Fi / LAN (" + addrs + ")", true));
      } else if (sh.target_exposure === "unknown") {
        titleLine.appendChild(makeBadge("unknown", "Bind address unknown", true));
      } else if (sh.target_port > 0) {
        titleLine.appendChild(makeBadge("unknown", "Bind address unknown", true));
      }

      if (sh.pending_site_approval) {
        titleLine.appendChild(makeBadge("amber", "Pending Pen Lock approval", true));
      }

      left.appendChild(titleLine);

      const meta = el("div", "row-meta");
      meta.appendChild(el("code", "", sh.target));
      meta.appendChild(el("span", "", "→ " + sh.url));
      if (sh.note && !sh.private) {
        meta.appendChild(el("span", "", "· " + sh.note));
      }

      let tipDrawer = null;
      if (!sh.folder && sh.target_exposure === "lan" && sh.target_lockdown_tip) {
        const tipBtn = el("button", "btn-link", "How to lock to 127.0.0.1");
        tipBtn.type = "button";
        tipDrawer = el("div", "tip-drawer");
        tipDrawer.hidden = true;
        tipDrawer.appendChild(el("strong", "", "Lockdown tip: "));
        tipDrawer.appendChild(document.createTextNode(sh.target_lockdown_tip));
        tipBtn.addEventListener("click", () => {
          tipDrawer.hidden = !tipDrawer.hidden;
        });
        meta.appendChild(tipBtn);
      }

      left.appendChild(meta);
      if (sh.unlisted && unlistedNote) {
        left.appendChild(el("div", "unlisted-note", unlistedNote));
      }

      const right = el("div", "row-right");
      const openA = makeSafeHttpsLink("btn btn-secondary btn-sm", "Open ↗", sh.url);
      if (openA) right.appendChild(openA);

      const stopBtn = el("button", "btn btn-danger btn-sm", "Stop");
      stopBtn.type = "button";
      right.appendChild(stopBtn);

      const confirmBar = el("div", "confirm-bar");
      confirmBar.hidden = true;
      confirmBar.appendChild(
        el("span", "", "Stop " + sh.url + " and release its name on " + (sh.pen_short || sh.zone) + "?")
      );
      const cActions = el("div", "confirm-actions");
      const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
      cancelBtn.type = "button";
      const confirmBtn = el("button", "btn btn-danger btn-sm", "Confirm stop");
      confirmBtn.type = "button";

      cancelBtn.addEventListener("click", () => {
        confirmBar.hidden = true;
      });
      confirmBtn.addEventListener("click", async () => {
        confirmBtn.disabled = true;
        confirmBtn.textContent = "Stopping…";
        try {
          const res = await apiPost("/api/shares/stop", {
            zone: sh.zone,
            fqdn: sh.fqdn,
          });
          showToast("Stopped " + sh.fqdn, false);
          if (res.unshare_site_cmd) {
            addActionNotice(
              "amber",
              "Finish unsharing on locked pen (" + sh.fqdn + ")",
              "This headless server holds no signing keys. Run this on your laptop to sign the Pen Lock unshare tombstone:",
              res.unshare_site_cmd
            );
          }
          await refresh();
        } catch (err) {
          showToast("Could not stop share: " + err.message, true);
          confirmBtn.disabled = false;
          confirmBtn.textContent = "Confirm stop";
        }
      });

      cActions.appendChild(cancelBtn);
      cActions.appendChild(confirmBtn);
      confirmBar.appendChild(cActions);

      stopBtn.addEventListener("click", () => {
        confirmBar.hidden = !confirmBar.hidden;
      });

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);

      if (sh.pending_site_approval) {
        const pa = sh.pending_site_approval;
        const box = el("div", "approval-box");
        box.appendChild(el("strong", "", "Pen Lock site approval required on your laptop"));
        if (pa.site_sas) {
          const sasLine = el("div", "cmd-row");
          sasLine.appendChild(el("span", "", "Site SAS:"));
          sasLine.appendChild(el("code", "", pa.site_sas));
          box.appendChild(sasLine);
        }
        if (pa.approve_cmd) {
          const cmdRow = el("div", "cmd-row");
          cmdRow.appendChild(el("code", "", pa.approve_cmd));
          cmdRow.appendChild(makeCopyButton(pa.approve_cmd));
          box.appendChild(cmdRow);
        }
        card.appendChild(box);
      }

      if (tipDrawer) card.appendChild(tipDrawer);
      card.appendChild(confirmBar);
      els.sharesList.appendChild(card);
    });
  }

  function syncServersFilterPills(knownCount, allCount) {
    const showAll = state.serversFilter === "all";
    els.serversFilterKnown.textContent = "Known apps (" + knownCount + ")";
    els.serversFilterAll.textContent = "All ports (" + allCount + ")";
    els.serversFilterKnown.classList.toggle("active", !showAll);
    els.serversFilterKnown.setAttribute("aria-selected", String(!showAll));
    els.serversFilterKnown.setAttribute("aria-pressed", String(!showAll));
    els.serversFilterAll.classList.toggle("active", showAll);
    els.serversFilterAll.setAttribute("aria-selected", String(showAll));
    els.serversFilterAll.setAttribute("aria-pressed", String(showAll));
  }

  function renderServers(allServers) {
    const list = Array.isArray(allServers) ? allServers : [];
    const knownServers = list.filter((s) => Boolean(s && s.known_app));
    const showAll = state.serversFilter === "all";
    syncServersFilterPills(knownServers.length, list.length);

    const servers = showAll ? list : knownServers;
    els.serversList.replaceChildren();
    els.serverCount.textContent = servers.length + (servers.length === 1 ? " server shown" : " servers shown");

    if (!list.length) {
      els.serversList.appendChild(
        el("div", "empty-state", "No local web servers detected right now. Start a local app, click Refresh, or share a folder.")
      );
      return;
    }

    if (!showAll && !knownServers.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el(
          "span",
          "",
          "No recognized web apps detected. Switch to All ports (" +
            list.length +
            ") to view other listening ports, or use Share a port or app to enter a port directly."
        )
      );
      const switchBtn = el("button", "btn btn-secondary btn-sm", "View All ports (" + list.length + ")");
      switchBtn.type = "button";
      switchBtn.addEventListener("click", () => {
        state.serversFilter = "all";
        renderServers(list);
      });
      empty.appendChild(switchBtn);
      els.serversList.appendChild(empty);
      return;
    }

    servers.forEach((srv) => {
      const card = el("div", srv.blocked ? "row-card row-card-blocked" : "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      titleLine.appendChild(el("span", "row-title", srv.label));
      titleLine.appendChild(el("code", "", ":" + srv.port));

      if (srv.blocked) {
        const blockBadge = (srv.port === 2375 || srv.port === 2376)
          ? "Blocked · Docker TCP API"
          : "Blocked · Debugger API";
        titleLine.appendChild(makeBadge("red", blockBadge, true));
      } else if (srv.exposure === "loopback") {
        titleLine.appendChild(makeBadge("green", "Loopback only (127.0.0.1)", true));
      } else if (srv.exposure === "lan") {
        const addrs = (srv.bind_addrs && srv.bind_addrs.length) ? srv.bind_addrs.join(", ") : "*:" + srv.port;
        titleLine.appendChild(makeBadge("amber", "Open on Wi-Fi / LAN (" + addrs + ")", true));
      } else {
        titleLine.appendChild(makeBadge("unknown", "Bind address unknown", true));
      }

      if (srv.dangerous_token && !srv.blocked) {
        titleLine.appendChild(makeBadge("red", "Requires typed confirmation", false));
      }
      if (srv.system_noise) {
        titleLine.appendChild(makeBadge("muted", "Background service", false));
      }

      left.appendChild(titleLine);

      const meta = el("div", "row-meta");
      const parts = [];
      if (srv.process) parts.push("Process: " + srv.process);
      if (srv.pid) parts.push("PID " + srv.pid);
      if (srv.bind_addrs && srv.bind_addrs.length) parts.push("Bound: " + srv.bind_addrs.join(", "));
      meta.appendChild(el("span", "", parts.join(" · ")));

      let tipDrawer = null;
      if (srv.blocked && srv.blocked_reason) {
        meta.appendChild(el("span", "", "· " + srv.blocked_reason));
      } else if (srv.exposure === "lan" && srv.lockdown_tip) {
        const tipBtn = el("button", "btn-link", "How to lock to 127.0.0.1");
        tipBtn.type = "button";
        tipDrawer = el("div", "tip-drawer");
        tipDrawer.hidden = true;
        tipDrawer.appendChild(el("strong", "", "Lockdown tip: "));
        tipDrawer.appendChild(document.createTextNode(srv.lockdown_tip));
        tipBtn.addEventListener("click", () => {
          tipDrawer.hidden = !tipDrawer.hidden;
        });
        meta.appendChild(tipBtn);
      }

      left.appendChild(meta);

      const right = el("div", "row-right");
      if (srv.shared_as && srv.shared_as.length) {
        srv.shared_as.forEach((ref) => {
          const a = makeSafeHttpsLink("btn btn-secondary btn-sm", ref.name + "." + ref.pen + " ↗", ref.url);
          if (a) right.appendChild(a);
        });
      }

      if (srv.blocked) {
        const blockedBtn = el("button", "btn btn-danger btn-sm", "Blocked");
        blockedBtn.type = "button";
        blockedBtn.disabled = true;
        blockedBtn.title = srv.blocked_reason || "Cannot be shared from the web console";
        right.appendChild(blockedBtn);
      } else {
        const shareBtn = el(
          "button",
          srv.shared_as && srv.shared_as.length ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm",
          srv.shared_as && srv.shared_as.length ? "Share again…" : "Add to pen…"
        );
        shareBtn.type = "button";
        shareBtn.addEventListener("click", () => openShareModal({ server: srv }));
        right.appendChild(shareBtn);
      }

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      if (tipDrawer) card.appendChild(tipDrawer);
      els.serversList.appendChild(card);
    });
  }

  function renderPens(pens) {
    els.pensList.replaceChildren();
    if (!pens.length) {
      els.pensList.appendChild(
        el("div", "empty-state", "This machine is not connected to any pens yet.")
      );
      return;
    }

    pens.forEach((p) => {
      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      titleLine.appendChild(el("span", "row-title", p.short_name || p.zone));
      titleLine.appendChild(
        makeBadge(p.primary ? "gold" : "muted", p.primary ? "Primary (console pen)" : "Secondary (shares only)", false)
      );
      if (p.pen_locked) {
        titleLine.appendChild(makeBadge("green", "Pen Lock", true));
      }
      titleLine.appendChild(makeBadge("muted", p.share_count + (p.share_count === 1 ? " share" : " shares"), false));
      left.appendChild(titleLine);

      const meta = el("div", "row-meta");
      meta.appendChild(el("code", "", p.zone));
      if (p.device_sas) {
        meta.appendChild(el("span", "", "Device SAS:"));
        meta.appendChild(el("code", "", p.device_sas));
      }
      left.appendChild(meta);

      const right = el("div", "row-right");
      const portalA = makeSafeHttpsLink("btn btn-secondary btn-sm", "Open portal ↗", p.portal_url);
      if (portalA) right.appendChild(portalA);

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.pensList.appendChild(card);
    });
  }

  function updateShareModalPreview() {
    const isPriv = els.sharePrivateName.checked;
    els.shareNameField.hidden = isPriv;
    els.shareName.required = !isPriv;
    els.shareUnlistedRow.hidden = !isPriv;
    if (!isPriv) {
      els.shareUnlisted.checked = false;
    }
    els.shareUnlistedNote.hidden = !(isPriv && els.shareUnlisted.checked);

    const name = (els.shareName.value || "<name>").trim().toLowerCase();
    const zone = els.sharePen.value;
    els.shareUrlPreview.textContent = zone
      ? "URL: https://" + name + "." + zone
      : "Lowercase letters, digits, and dashes.";
  }

  const RESERVED_SHARE_NAMES = new Set([
    "home", "www", "mail", "api", "admin", "auth", "login", "gate", "pen", "pens", "hogman", "ns1", "ns2", "dns", "derp", "relay", "console", "status",
  ]);

  function defaultFolderShareName(folderPath) {
    const trimmed = String(folderPath || "").trim().replace(/[\\/]+$/, "");
    if (!trimmed || /^[a-zA-Z]:$/.test(trimmed)) {
      return "files";
    }
    const parts = trimmed.split(/[\\/]+/);
    const last = parts[parts.length - 1] || "";
    if (!last || /^[a-zA-Z]:$/.test(last)) {
      return "files";
    }
    let slug = last.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
    if (slug.length > 63) {
      slug = slug.slice(0, 63).replace(/-+$/g, "");
    }
    if (!slug || RESERVED_SHARE_NAMES.has(slug)) {
      return "files";
    }
    return slug;
  }

  function openShareModal(opts) {
    const srv = (opts && opts.server) || null;
    const folder = (opts && opts.folder) || "";
    state.selectedServer = srv;

    els.shareError.hidden = true;
    els.sharePrivateName.checked = false;
    els.shareUnlisted.checked = false;
    els.shareIdentityHeaders.checked = false;
    els.shareNote.value = "";

    if (srv) {
      els.shareModalTitle.textContent = "Add " + srv.label + " (:" + srv.port + ") to a pen";
      els.shareTarget.value = srv.target || String(srv.port);
      els.shareName.value = srv.suggested_name || "";
      els.shareNote.value = srv.label || "";
      if (srv.exposure === "lan") {
        els.shareLanWarning.hidden = false;
        els.shareLanWarningText.textContent =
          "Port " + srv.port + " is currently listening on your local network (" + (srv.bind_addrs || []).join(", ") + "). " +
          (srv.lockdown_tip || "Bind it to 127.0.0.1 if you only want it reachable through Hogman.");
      } else {
        els.shareLanWarning.hidden = true;
      }
    } else if (folder) {
      els.shareModalTitle.textContent = "Share a folder to a pen";
      els.shareTarget.value = folder;
      els.shareName.value = defaultFolderShareName(folder);
      els.shareLanWarning.hidden = true;
    } else {
      els.shareModalTitle.textContent = "Share a custom port or local URL";
      els.shareTarget.value = "";
      els.shareName.value = "";
      els.shareLanWarning.hidden = true;
    }

    const pens = (state.overview && state.overview.pens) || [];
    els.sharePen.replaceChildren();
    pens.forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p.zone;
      opt.textContent = (p.short_name || p.zone) + " (" + p.zone + ")" + (p.primary ? " — primary" : "");
      els.sharePen.appendChild(opt);
    });
    els.destPenEmpty.hidden = pens.length > 0;
    els.shareSubmitBtn.disabled = pens.length === 0;
    els.shareSubmitBtn.textContent = "Share to pen";
    updateShareModalPreview();
    els.shareModal.hidden = false;
    (els.shareTarget.value ? els.shareName : els.shareTarget).focus();
  }

  function closeShareModal() {
    els.shareModal.hidden = true;
  }

  function openDangerModal(token, reason, payload) {
    state.requiredDangerToken = token;
    state.pendingSharePayload = payload;
    els.dangerReasonText.textContent = reason || "This loopback target exposes sensitive host capabilities.";
    els.dangerTokenLabel.textContent = token;
    els.dangerConfirmInput.value = "";
    els.dangerSubmitBtn.disabled = true;
    els.dangerModal.hidden = false;
    els.dangerConfirmInput.focus();
  }

  function closeDangerModal() {
    els.dangerModal.hidden = true;
    state.requiredDangerToken = "";
    state.pendingSharePayload = null;
  }

  async function submitSharePayload(payload) {
    els.shareError.hidden = true;
    els.shareSubmitBtn.disabled = true;
    els.shareSubmitBtn.textContent = "Sharing…";
    try {
      const res = await apiPost("/api/shares", payload);
      closeDangerModal();
      closeShareModal();
      showToast("Share is live: " + (res.share && res.share.url ? res.share.url : "created"), false);
      if (res.pending_site_approval && res.pending_site_approval.approve_cmd) {
        const pa = res.pending_site_approval;
        addActionNotice(
          "amber",
          "Approve new site on locked pen (" + pa.fqdn + ")",
          pa.site_sas
            ? "Verify Site SAS " + pa.site_sas + " and run this on your laptop:"
            : "Run this on your laptop to sign the Pen Lock SiteAttestation:",
          pa.approve_cmd
        );
      }
      await refresh();
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === "dangerous_target_confirmation_required" && err.data.confirm_token) {
        els.shareSubmitBtn.disabled = false;
        els.shareSubmitBtn.textContent = "Share to pen";
        openDangerModal(err.data.confirm_token, err.data.reason, payload);
        return;
      }
      closeDangerModal();
      els.shareError.textContent = err.message;
      els.shareError.hidden = false;
      els.shareSubmitBtn.disabled = false;
      els.shareSubmitBtn.textContent = "Share to pen";
    }
  }

  async function openFolderModal(fromShare) {
    state.folderOpenFromShare = !!fromShare;
    els.folderError.hidden = true;
    els.folderModal.hidden = false;
    await loadFolder(state.folderPath || "");
  }

  function closeFolderModal() {
    els.folderModal.hidden = true;
  }

  async function loadFolder(reqPath) {
    els.folderError.hidden = true;
    try {
      const q = reqPath ? "?path=" + encodeURIComponent(reqPath) : "";
      const data = await apiGet("/api/folders" + q);
      state.folderRoot = data.root || "";
      state.folderPath = data.path || "";
      state.folderParent = data.parent || "";
      els.folderCurrentPath.textContent = data.path;
      els.folderUpBtn.disabled = !data.parent;
      const isHomeRoot = data.path === data.root;
      els.folderSelectBtn.disabled = isHomeRoot;
      els.folderRootHint.hidden = !isHomeRoot;
      els.folderFileCount.textContent =
        data.file_count + (data.file_count === 1 ? " file here" : " files here");

      els.folderShortcuts.replaceChildren();
      (data.shortcuts || []).forEach((sc) => {
        const b = el("button", "btn btn-secondary btn-sm", sc.name);
        b.type = "button";
        b.addEventListener("click", () => loadFolder(sc.path));
        els.folderShortcuts.appendChild(b);
      });

      els.folderList.replaceChildren();
      if (!data.dirs || !data.dirs.length) {
        els.folderList.appendChild(el("div", "empty-state", "No subfolders here."));
      } else {
        data.dirs.forEach((d) => {
          const btn = el("button", "folder-item", "📁  " + d.name);
          btn.type = "button";
          btn.addEventListener("click", () => loadFolder(d.path));
          els.folderList.appendChild(btn);
        });
      }
    } catch (err) {
      els.folderError.textContent = err.message;
      els.folderError.hidden = false;
    }
  }

  function openConnectPenModal() {
    els.connectPenError.hidden = true;
    els.connectPenCode.value = "";
    els.connectPenSubmit.disabled = false;
    els.connectPenSubmit.textContent = "Connect pen";
    els.connectPenModal.hidden = false;
    els.connectPenCode.focus();
  }

  function closeConnectPenModal() {
    els.connectPenCode.value = "";
    els.connectPenModal.hidden = true;
  }

  async function refresh() {
    els.refreshBtn.disabled = true;
    els.refreshBtn.textContent = "Refreshing…";
    try {
      const ov = await apiGet("/api/overview?all=1");
      state.overview = ov;
      state.mode = ov.mode || state.mode;
      els.authBanner.hidden = true;

      els.modeLabel.textContent = ov.mode === "remote" ? "REMOTE CONSOLE" : "LOCAL CONSOLE";
      els.hostMeta.textContent = (ov.hostname || "this machine") + " · " + (ov.platform || "");
      if (ov.caller && ov.caller.handle) {
        els.authCallerPill.textContent = "Pen Lock: " + ov.caller.handle;
        els.authCallerPill.hidden = false;
      } else {
        els.authCallerPill.hidden = true;
      }

      const pens = ov.pens || [];
      const shares = ov.shares || [];
      els.statPens.textContent = pens.length + (pens.length === 1 ? " pen" : " pens");
      els.statShares.textContent = shares.length + (shares.length === 1 ? " share" : " shares");
      els.connectPenBtn.hidden = !ov.can_connect_pen;

      renderConsoleRoute(ov);
      renderShares(shares, ov.unlisted_note || "");
      renderServers(ov.servers || []);
      renderPens(pens);
    } catch (err) {
      if (err.status === 401) {
        clearStoredSession();
        els.authBanner.textContent = "Session not authenticated or expired. Open this console from 'hogman ui' to start a new session.";
        els.authBanner.hidden = false;
      } else {
        showToast("Failed to load machine status: " + err.message, true);
      }
    } finally {
      els.refreshBtn.disabled = false;
      els.refreshBtn.textContent = "Refresh";
    }
  }

  // Event wiring
  els.refreshBtn.addEventListener("click", refresh);
  els.serversFilterKnown.addEventListener("click", () => {
    state.serversFilter = "known";
    renderServers((state.overview && state.overview.servers) || []);
  });
  els.serversFilterAll.addEventListener("click", () => {
    state.serversFilter = "all";
    renderServers((state.overview && state.overview.servers) || []);
  });
  els.shareFolderBtn.addEventListener("click", () => openFolderModal(false));
  els.shareCustomBtn.addEventListener("click", () => openShareModal({}));
  els.openFolderPickerBtn.addEventListener("click", () => openFolderModal(true));
  els.connectPenBtn.addEventListener("click", openConnectPenModal);

  els.shareModalClose.addEventListener("click", closeShareModal);
  els.shareCancelBtn.addEventListener("click", closeShareModal);
  els.shareName.addEventListener("input", updateShareModalPreview);
  els.sharePen.addEventListener("change", updateShareModalPreview);
  els.sharePrivateName.addEventListener("change", updateShareModalPreview);
  els.shareUnlisted.addEventListener("change", updateShareModalPreview);

  els.dangerModalClose.addEventListener("click", closeDangerModal);
  els.dangerCancelBtn.addEventListener("click", closeDangerModal);
  els.dangerConfirmInput.addEventListener("input", () => {
    els.dangerSubmitBtn.disabled =
      els.dangerConfirmInput.value.trim() !== state.requiredDangerToken;
  });
  els.dangerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.pendingSharePayload) return;
    if (els.dangerConfirmInput.value.trim() !== state.requiredDangerToken) return;
    const confirmed = Object.assign({}, state.pendingSharePayload, {
      confirm_dangerous_target: state.requiredDangerToken,
    });
    await submitSharePayload(confirmed);
  });

  els.folderModalClose.addEventListener("click", closeFolderModal);
  els.folderCancelBtn.addEventListener("click", closeFolderModal);
  els.folderUpBtn.addEventListener("click", () => {
    if (state.folderParent) loadFolder(state.folderParent);
  });
  els.folderSelectBtn.addEventListener("click", () => {
    const picked = state.folderPath;
    if (!picked || picked === state.folderRoot) return;
    closeFolderModal();
    if (state.folderOpenFromShare) {
      els.shareTarget.value = picked;
      if (!els.shareName.value) {
        els.shareName.value = defaultFolderShareName(picked);
      }
      updateShareModalPreview();
    } else {
      openShareModal({ folder: picked });
    }
  });

  els.shareForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const isPriv = els.sharePrivateName.checked;
    const payload = {
      zone: els.sharePen.value,
      name: isPriv ? "" : els.shareName.value.trim(),
      target: els.shareTarget.value.trim(),
      note: els.shareNote.value.trim(),
      private: isPriv,
      unlisted: isPriv && els.shareUnlisted.checked,
      pen_only: false,
      identity_headers: els.shareIdentityHeaders.checked,
      confirm_dangerous_target: "",
    };
    await submitSharePayload(payload);
  });

  els.connectPenClose.addEventListener("click", closeConnectPenModal);
  els.connectPenCancel.addEventListener("click", closeConnectPenModal);
  els.connectPenForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = els.connectPenCode.value.trim();
    els.connectPenCode.value = "";
    if (!code) return;
    els.connectPenError.hidden = true;
    els.connectPenSubmit.disabled = true;
    els.connectPenSubmit.textContent = "Connecting…";
    try {
      const pen = await apiPost("/api/pens/connect", { code: code });
      closeConnectPenModal();
      showToast("Connected to " + (pen.short_name || pen.zone) + " (shares-only)", false);
      if (pen.device_sas) {
        addActionNotice(
          "green",
          "Connected secondary pen: " + (pen.short_name || pen.zone),
          "Verify this Device SAS fingerprint when approving the server on your locked pen:",
          pen.device_sas
        );
      }
      await refresh();
    } catch (err) {
      els.connectPenError.textContent = err.message;
      els.connectPenError.hidden = false;
      els.connectPenSubmit.disabled = false;
      els.connectPenSubmit.textContent = "Connect pen";
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!els.dangerModal.hidden) closeDangerModal();
      else if (!els.folderModal.hidden) closeFolderModal();
      else if (!els.connectPenModal.hidden) closeConnectPenModal();
      else if (!els.shareModal.hidden) closeShareModal();
    }
  });

  async function init() {
    try {
      const launchTok = extractHashLaunchToken();
      if (launchTok) {
        await exchangeLaunchToken(launchTok);
      } else {
        const stored = loadStoredSession();
        if (stored) {
          state.mode = "local";
          state.bearerToken = stored.token;
          state.csrfToken = stored.csrfToken;
        } else {
          state.mode = "remote";
        }
      }
      await refresh();
    } catch (err) {
      els.authBanner.textContent = err.message;
      els.authBanner.hidden = false;
    }
  }

  init();
})();
