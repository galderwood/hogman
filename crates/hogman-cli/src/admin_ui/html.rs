//! Embedded static HTML, CSS, and JavaScript assets for the Local Admin UI
//! (strict CSP: zero inline scripts/styles, zero `innerHTML`, pure DOM APIs).

/// Embedded HTML shell for the Local Admin UI (zero inline script/style for strict CSP).
pub(super) const ADMIN_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hogman Local Admin</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <h1>Hogman V2 Local Admin</h1>
      <button id="logout-btn" type="button" hidden>Sign out</button>
    </header>

    <section id="login-view" class="card">
      <h2>Enter Pairing Code</h2>
      <p class="muted">Enter the single-use pairing code displayed in your terminal or system tray. Tokens stay strictly in sessionStorage (zero cookies).</p>
      <form id="login-form">
        <label for="pairing-code">Pairing code</label>
        <input id="pairing-code" name="code" type="text" autocomplete="off" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX" required>
        <button type="submit">Authenticate</button>
      </form>
      <p id="login-error" class="error" role="alert" hidden></p>
    </section>

    <section id="dashboard-view" hidden>
      <div class="toolbar">
        <span id="ws-status" class="badge">Disconnected</span>
        <button id="refresh-btn" type="button">Refresh</button>
      </div>
      <div id="action-banner" class="banner" role="status" hidden></div>
      <div id="pens-root"></div>
    </section>
  </main>
  <script src="/app.js" defer></script>
</body>
</html>
"#;

pub(super) const ADMIN_STYLE_CSS: &str = r#":root {
  color-scheme: light dark;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
}
body { margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }
.shell { max-width: 960px; margin: 0 auto; }
.topbar, .toolbar, .card-head, .row { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
.topbar, .toolbar { margin-bottom: 14px; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 18px; }
.section { border-top: 1px solid #e2e8f0; margin-top: 14px; padding-top: 12px; }
.muted { color: #64748b; font-size: 13px; }
.error { color: #b91c1c; font-weight: 600; }
.banner { padding: 10px 12px; border-radius: 6px; margin-bottom: 14px; background: #e0f2fe; border: 1px solid #7dd3fc; font-size: 13px; }
.banner.is-error { background: #fee2e2; border-color: #fca5a5; color: #991b1b; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; color: #0f172a; font-size: 12px; }
.badge-host { background: #dcfce7; color: #166534; }
.badge-up { background: #dbeafe; color: #1d4ed8; }
.list { list-style: none; padding: 0; margin: 8px 0; }
.list li { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 6px 0; border-bottom: 1px solid #f1f5f9; flex-wrap: wrap; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.inline-form { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
.inline-form input[type="text"], .inline-form input[type="number"] { flex: 1 1 140px; padding: 6px 8px; font-family: ui-monospace, monospace; font-size: 12px; }
.inline-form label { font-size: 12px; display: inline-flex; align-items: center; gap: 4px; }
.invite-box { margin-top: 8px; padding: 10px; background: #f8fafc; border: 1px dashed #94a3b8; border-radius: 6px; }
.invite-box pre { margin: 6px 0; white-space: pre-wrap; word-break: break-all; font-size: 12px; }
#login-form input[type="text"] { width: 100%; box-sizing: border-box; padding: 8px; margin: 8px 0 12px; font-family: ui-monospace, monospace; }
button { padding: 6px 12px; border-radius: 6px; border: 1px solid #cbd5e1; background: #0f172a; color: #fff; cursor: pointer; font-size: 13px; }
button.secondary { background: #fff; color: #0f172a; }
button.danger { background: #b91c1c; border-color: #991b1b; }
a { color: #1d4ed8; }
"#;

pub(super) const ADMIN_APP_JS: &str = r##"(() => {
  const TOKEN_KEY = "hogman_admin_bearer_token";
  const loginView = document.getElementById("login-view");
  const dashView = document.getElementById("dashboard-view");
  const loginForm = document.getElementById("login-form");
  const codeInput = document.getElementById("pairing-code");
  const loginErr = document.getElementById("login-error");
  const logoutBtn = document.getElementById("logout-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const wsStatus = document.getElementById("ws-status");
  const banner = document.getElementById("action-banner");
  const pensRoot = document.getElementById("pens-root");
  let socket = null;
  const inviteOutputByPen = new Map();

  function getToken() { return window.sessionStorage.getItem(TOKEN_KEY) || ""; }
  function setToken(tok) {
    if (tok) window.sessionStorage.setItem(TOKEN_KEY, tok);
    else window.sessionStorage.removeItem(TOKEN_KEY);
  }
  function shortKey(hex) {
    if (!hex || hex.length <= 16) return hex || "";
    return `${hex.slice(0, 8)}...${hex.slice(-8)}`;
  }
  function setBanner(msg, isError) {
    if (!msg) { banner.hidden = true; banner.textContent = ""; return; }
    banner.textContent = msg;
    banner.className = isError ? "banner is-error" : "banner";
    banner.hidden = false;
  }
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }
  function textInput(placeholder, name, required) {
    const inp = document.createElement("input");
    inp.type = "text";
    inp.name = name;
    inp.placeholder = placeholder;
    inp.autocomplete = "off";
    inp.spellcheck = false;
    if (required) inp.required = true;
    return inp;
  }
  async function apiPost(path, payload) {
    const token = getToken();
    const res = await fetch(path, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      setToken("");
      showLogin("Session expired. Enter a fresh pairing code.");
      throw new Error(data.error || "Unauthorized");
    }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }
  function showLogin(msg) {
    if (socket) { socket.close(); socket = null; }
    dashView.hidden = true;
    logoutBtn.hidden = true;
    loginView.hidden = false;
    setBanner("", false);
    if (msg) { loginErr.textContent = msg; loginErr.hidden = false; }
    else { loginErr.hidden = true; }
  }
  const SAFE_SHARE_FQDN_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?--[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:--[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)?\.[a-z0-9.-]+$/;
  function isSafeShareFqdn(fqdn) {
    if (typeof fqdn !== "string" || fqdn.length === 0 || fqdn.length > 253) return false;
    if (fqdn.includes("..") || fqdn.includes("/") || fqdn.includes("?") || fqdn.includes("#") || fqdn.endsWith(".")) return false;
    return SAFE_SHARE_FQDN_RE.test(fqdn);
  }
  function buildSharesSection(pen) {
    const sec = el("div", "section");
    sec.appendChild(el("h3", "", `Shares (${(pen.shares || []).length})`));
    const ul = el("ul", "list");
    for (const share of (pen.shares || [])) {
      const li = document.createElement("li");
      const info = el("div", "row");
      const labelText = share.display_name || share.share_slug;
      if (isSafeShareFqdn(share.fqdn)) {
        const link = document.createElement("a");
        link.href = `https://${share.fqdn}/`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = labelText;
        info.appendChild(link);
      } else {
        info.appendChild(el("span", "", labelText));
      }
      info.appendChild(el("span", "mono muted", share.fqdn));
      if (share.subpen_slug) info.appendChild(el("span", "badge", `subpen:${share.subpen_slug}`));
      li.appendChild(info);
      const rmBtn = el("button", "secondary", "Remove");
      rmBtn.type = "button";
      rmBtn.addEventListener("click", async () => {
        try {
          setBanner("Waiting for terminal confirmation...", false);
          await apiPost("/api/actions/share/remove", {
            pen: pen.pen_slug,
            share: share.share_slug,
            subpen: share.subpen_slug || null,
          });
          setBanner(`Removed share ${share.share_slug}.`, false);
        } catch (err) { setBanner(err.message, true); }
      });
      li.appendChild(rmBtn);
      ul.appendChild(li);
    }
    if (!pen.shares || pen.shares.length === 0) ul.appendChild(el("li", "muted", "No shares published yet."));
    sec.appendChild(ul);

    const form = el("form", "inline-form");
    const slugIn = textInput("share slug", "share", true);
    const hostIn = textInput("host pubkey (64 hex)", "host_pubkey", true);
    const dispIn = textInput("display name (opt)", "display_name", false);
    const spIn = textInput("subpen (opt)", "subpen", false);
    const addBtn = el("button", "", "Add Share");
    addBtn.type = "submit";
    form.append(slugIn, hostIn, dispIn, spIn, addBtn);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        setBanner("Waiting for terminal confirmation...", false);
        await apiPost("/api/actions/share/add", {
          pen: pen.pen_slug,
          share: slugIn.value.trim(),
          host_pubkey: hostIn.value.trim(),
          display_name: dispIn.value.trim() || null,
          subpen: spIn.value.trim() || null,
        });
        form.reset();
        setBanner("Share published.", false);
      } catch (err) { setBanner(err.message, true); }
    });
    sec.appendChild(form);
    return sec;
  }
  function buildMembersSection(pen) {
    const sec = el("div", "section");
    sec.appendChild(el("h3", "", `Members (${(pen.members || []).length})`));
    const ul = el("ul", "list");
    for (const m of (pen.members || [])) {
      const li = document.createElement("li");
      const info = el("div", "row");
      info.appendChild(el("strong", "", m.handle || "member"));
      info.appendChild(el("span", "muted", m.device_name || "device"));
      const pk = el("span", "mono muted", shortKey(m.device_pubkey_hex));
      pk.title = m.device_pubkey_hex;
      info.appendChild(pk);
      if (m.is_host) info.appendChild(el("span", "badge badge-host", "Host"));
      li.appendChild(info);
      const kickBtn = el("button", "danger", "Kick");
      kickBtn.type = "button";
      kickBtn.addEventListener("click", async () => {
        try {
          setBanner("Waiting for terminal confirmation...", false);
          await apiPost("/api/owner/mutate", {
            kind: "revoke_device",
            pen_slug: pen.pen_slug,
            target: m.device_pubkey_hex,
          });
          setBanner(`Revoked device ${shortKey(m.device_pubkey_hex)}.`, false);
        } catch (err) { setBanner(err.message, true); }
      });
      li.appendChild(kickBtn);
      ul.appendChild(li);
    }
    if (!pen.members || pen.members.length === 0) ul.appendChild(el("li", "muted", "No active members cached."));
    sec.appendChild(ul);
    return sec;
  }
  function buildInvitesSection(pen) {
    const sec = el("div", "section");
    const head = el("div", "row");
    head.appendChild(el("h3", "", "Invites"));
    const genForm = el("form", "inline-form");
    const forIn = textInput("for handle (opt, existing member)", "for_handle", false);
    const genBtn = el("button", "", "Create Invite");
    genBtn.type = "submit";
    genForm.append(forIn, genBtn);
    const outBox = el("div", "invite-box");
    const renderInvite = (inv) => {
      outBox.textContent = "";
      if (!inv) { outBox.hidden = true; return; }
      outBox.hidden = false;
      const lines = [
        `invite_token_oob: ${inv.invite_token_oob}`,
        `invite_id: ${inv.invite_id}`,
        `expires_at_unix: ${inv.expires_at_unix}`,
        `registry_synced: ${inv.registry_synced}`,
      ];
      if (inv.pinned_handle) lines.push(`pinned_handle: ${inv.pinned_handle}`);
      const summary = lines.join("\n");
      outBox.appendChild(el("strong", "", "One-time 1-Key Invite (share out-of-band):"));
      outBox.appendChild(el("pre", "mono", summary));
      const copyBtn = el("button", "secondary", "Copy Invite Key");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => {
        if (navigator.clipboard) navigator.clipboard.writeText(inv.invite_token_oob || summary).catch(() => {});
      });
      outBox.appendChild(copyBtn);
    };
    renderInvite(inviteOutputByPen.get(pen.pen_slug));
    genForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        setBanner("Waiting for terminal confirmation...", false);
        const inv = await apiPost("/api/actions/invite", {
          pen: pen.pen_slug,
          for_handle: forIn.value.trim() || null,
        });
        inviteOutputByPen.set(pen.pen_slug, inv);
        renderInvite(inv);
        genForm.reset();
        setBanner("1-key invite created. Share invite_token_oob out-of-band.", false);
      } catch (err) { setBanner(err.message, true); }
    });
    head.appendChild(genForm);
    sec.appendChild(head);
    sec.appendChild(outBox);

    sec.appendChild(el(
      "p",
      "muted",
      "Ask the joiner to read you the code shown on their screen. Don't approve on a code you got any other way."
    ));
    const appForm = el("form", "inline-form");
    const invIdIn = textInput("invite_id (32 hex)", "invite_id", true);
    const overrideHandleIn = textInput("override handle (opt, collision)", "override_handle", false);
    const downgradeLbl = document.createElement("label");
    const downgradeChk = document.createElement("input");
    downgradeChk.type = "checkbox";
    downgradeChk.name = "downgrade_to_personal";
    downgradeLbl.append(downgradeChk, document.createTextNode("Downgrade SERVER to Personal Device"));
    const appBtn = el("button", "", "Approve Invite");
    appBtn.type = "submit";
    appForm.append(invIdIn, overrideHandleIn, downgradeLbl, appBtn);
    appForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        setBanner("Waiting for terminal confirmation...", false);
        await apiPost("/api/actions/approve", {
          pen: pen.pen_slug,
          invite_id: invIdIn.value.trim(),
          override_handle: overrideHandleIn.value.trim() || null,
          downgrade_to_personal: downgradeChk.checked,
        });
        appForm.reset();
        setBanner("Invite approved.", false);
      } catch (err) { setBanner(err.message, true); }
    });
    sec.appendChild(appForm);
    return sec;
  }
  function buildSubpensAndGrantsSection(pen) {
    const sec = el("div", "section");
    sec.appendChild(el("h3", "", `Sub-Pens (${(pen.subpens || []).length}) & ACME Grants`));
    const ul = el("ul", "list");
    for (const sp of (pen.subpens || [])) {
      const li = document.createElement("li");
      li.appendChild(el("strong", "", `${sp.name || sp.slug} (${sp.slug})`));
      li.appendChild(el("span", "badge", `${sp.member_count} member(s)`));
      ul.appendChild(li);
    }
    if (!pen.subpens || pen.subpens.length === 0) ul.appendChild(el("li", "muted", "No Sub-Pens configured."));
    sec.appendChild(ul);

    const spForm = el("form", "inline-form");
    const spSlugIn = textInput("new subpen slug", "subpen", true);
    const spAdminIn = textInput("admin pubkey (opt)", "admin_device", false);
    const spBtn = el("button", "", "Create Sub-Pen");
    spBtn.type = "submit";
    spForm.append(spSlugIn, spAdminIn, spBtn);
    spForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        setBanner("Waiting for terminal confirmation...", false);
        await apiPost("/api/actions/subpen/create", {
          pen: pen.pen_slug,
          subpen: spSlugIn.value.trim(),
          admin_device: spAdminIn.value.trim() || null,
        });
        spForm.reset();
        setBanner("Sub-Pen created.", false);
      } catch (err) { setBanner(err.message, true); }
    });
    sec.appendChild(spForm);

    const grantForm = el("form", "inline-form");
    const gHostIn = textInput("host pubkey (64 hex)", "host_pubkey", true);
    const gSubIn = textInput("subpen slug (opt)", "subpen", false);
    const gTtlIn = document.createElement("input");
    gTtlIn.type = "number";
    gTtlIn.min = "1";
    gTtlIn.max = "90";
    gTtlIn.value = "30";
    gTtlIn.placeholder = "ttl days";
    const gBtn = el("button", "", "Issue ACME Grant");
    gBtn.type = "submit";
    grantForm.append(gHostIn, gSubIn, gTtlIn, gBtn);
    grantForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        setBanner("Waiting for terminal confirmation...", false);
        const out = await apiPost("/api/actions/grant/issue", {
          pen: pen.pen_slug,
          host_pubkey: gHostIn.value.trim(),
          subpen: gSubIn.value.trim() || null,
          ttl_days: Number(gTtlIn.value) || 30,
        });
        grantForm.reset();
        gTtlIn.value = "30";
        setBanner(`Issued ACME grant ${out.grant_id || ""}.`, false);
      } catch (err) { setBanner(err.message, true); }
    });
    sec.appendChild(grantForm);
    return sec;
  }
  function renderSnapshot(snap) {
    pensRoot.textContent = "";
    const pens = (snap && Array.isArray(snap.pens)) ? snap.pens : [];
    if (pens.length === 0) {
      pensRoot.appendChild(el("p", "muted", "No pens configured yet."));
      return;
    }
    for (const pen of pens) {
      const card = el("section", "card");
      const head = el("div", "card-head");
      head.appendChild(el("h2", "", `${pen.pen_name || pen.pen_slug} (${pen.pen_slug}.${pen.pen_apex})`));
      const controls = el("div", "row");
      const portText = pen.proxy_port ? `Proxy: running (127.0.0.1:${pen.proxy_port})` : "Proxy: stopped";
      controls.appendChild(el("span", pen.proxy_port ? "badge badge-up" : "badge", portText));
      const syncBtn = el("button", "secondary", "Sync Now");
      syncBtn.type = "button";
      syncBtn.addEventListener("click", async () => {
        try {
          setBanner(`Syncing ${pen.pen_slug}...`, false);
          await apiPost("/api/actions/sync", { pen: pen.pen_slug });
          setBanner(`Synced ${pen.pen_slug}.`, false);
        } catch (err) { setBanner(err.message, true); }
      });
      controls.appendChild(syncBtn);
      head.appendChild(controls);
      card.appendChild(head);
      card.appendChild(el(
        "p",
        "muted",
        `Status: ${pen.status} | Owner epoch: ${pen.owner_epoch} | GMK epoch: ${pen.gmk_epoch} | Seq: ${pen.head_seq}`
      ));
      card.appendChild(buildSharesSection(pen));
      card.appendChild(buildMembersSection(pen));
      card.appendChild(buildInvitesSection(pen));
      card.appendChild(buildSubpensAndGrantsSection(pen));
      pensRoot.appendChild(card);
    }
  }
  function connectWs(token) {
    if (socket) socket.close();
    socket = new WebSocket(`ws://${window.location.host}/api/ws`);
    socket.addEventListener("open", () => {
      socket.send(JSON.stringify({ type: "auth", token }));
    });
    socket.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "auth_ok" || msg.type === "status") {
          wsStatus.textContent = "Live (WS authenticated)";
          renderSnapshot(msg.snapshot);
        }
      } catch (_) {}
    });
    socket.addEventListener("close", () => { wsStatus.textContent = "Disconnected"; });
  }
  async function loadDashboard() {
    const token = getToken();
    if (!token) { showLogin(""); return; }
    const res = await fetch("/api/status", { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) { setToken(""); showLogin("Session expired. Enter a fresh pairing code."); return; }
    const snap = await res.json();
    loginView.hidden = true;
    dashView.hidden = false;
    logoutBtn.hidden = false;
    renderSnapshot(snap);
    connectWs(token);
  }
  loginForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    loginErr.hidden = true;
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: codeInput.value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.token) {
      loginErr.textContent = data.error || "Authentication failed";
      loginErr.hidden = false;
      return;
    }
    codeInput.value = "";
    setToken(data.token);
    await loadDashboard();
  });
  logoutBtn.addEventListener("click", async () => {
    const token = getToken();
    if (token) {
      await fetch("/api/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    }
    setToken("");
    showLogin("");
  });
  refreshBtn.addEventListener("click", () => { loadDashboard().catch(() => {}); });
  loadDashboard().catch(() => showLogin(""));
})();
"##;

/// Same-origin external bootstrap script for `POST /pair` (preserves strict `script-src 'self'`
/// CSP with zero inline script, zero cookies, and zero tokens in URL).
pub(super) const ADMIN_PAIR_BOOTSTRAP_JS: &str = r##"(() => {
  const TOKEN_KEY = "hogman_admin_bearer_token";
  const meta = document.querySelector('meta[name="hogman-session-token"]');
  const token = meta ? (meta.getAttribute("content") || "") : "";
  if (meta) meta.remove();
  if (/^[0-9a-f]{64}$/.test(token)) {
    window.sessionStorage.setItem(TOKEN_KEY, token);
  }
  window.location.replace("/");
})();
"##;

/// Escapes special HTML characters for safe embedding inside HTML text or attribute values.
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders the strict-CSP bootstrap HTML returned by a valid `POST /pair` submission.
///
/// Uses an external same-origin `/pair-bootstrap.js` script so `script-src 'self'` never loosens.
pub(super) fn render_pair_bootstrap_html(token_hex: &str) -> zeroize::Zeroizing<String> {
    debug_assert!(
        token_hex.len() == 64 && token_hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "session token must be 64 hex chars"
    );
    zeroize::Zeroizing::new(format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"hogman-session-token\" content=\"{token_hex}\">\n  <title>Hogman Local Admin</title>\n</head>\n<body>\n  <p>Authenticated. Redirecting to Hogman Local Admin...</p>\n  <script src=\"/pair-bootstrap.js\" defer></script>\n</body>\n</html>\n"
    ))
}

/// Renders a minimal strict-CSP HTML error page when `POST /pair` fails validation.
pub(super) fn render_pair_error_html(message: &str) -> String {
    let escaped = escape_html(message);
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <title>Hogman Local Admin — Pairing Failed</title>\n  <link rel=\"stylesheet\" href=\"/style.css\">\n</head>\n<body>\n  <main class=\"shell\">\n    <section class=\"card\">\n      <h1>Pairing Failed</h1>\n      <p class=\"error\">{escaped}</p>\n      <p><a href=\"/\">Open Local Admin login</a></p>\n    </section>\n  </main>\n</body>\n</html>\n"
    )
}

/// Renders the ephemeral `0600` local HTML auto-POST launcher file opened by the OS browser.
pub(super) fn render_auto_launch_html(
    pair_action_url: &str,
    pairing_code: &str,
) -> zeroize::Zeroizing<String> {
    let escaped_url = escape_html(pair_action_url);
    let escaped_code = escape_html(pairing_code);
    zeroize::Zeroizing::new(format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"referrer\" content=\"no-referrer\">\n  <title>Opening Hogman Local Admin...</title>\n</head>\n<body>\n  <p>Opening Hogman Local Admin...</p>\n  <form method=\"POST\" action=\"{escaped_url}\">\n    <input type=\"hidden\" name=\"code\" value=\"{escaped_code}\">\n    <noscript><button type=\"submit\">Continue to Hogman Local Admin</button></noscript>\n  </form>\n  <script>document.forms[0].submit();</script>\n</body>\n</html>\n"
    ))
}
