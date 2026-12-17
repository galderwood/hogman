//! Embedded static HTML, CSS, and JavaScript assets for the Local Admin UI
//! (zero inline scripts/styles for strict CSP).

/// Minimal embedded HTML single-page Local Admin UI (zero inline script/style for strict CSP).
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
.shell { max-width: 820px; margin: 0 auto; }
.topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
.muted { color: #64748b; font-size: 14px; }
.error { color: #b91c1c; font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; font-size: 12px; }
.toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
input[type="text"] { width: 100%; box-sizing: border-box; padding: 8px; margin: 8px 0 12px; font-family: ui-monospace, monospace; }
button { padding: 8px 14px; border-radius: 6px; border: 1px solid #cbd5e1; background: #0f172a; color: #fff; cursor: pointer; }
"#;

pub(super) const ADMIN_APP_JS: &str = r#"(() => {
  const TOKEN_KEY = "hogman_admin_bearer_token";
  const loginView = document.getElementById("login-view");
  const dashView = document.getElementById("dashboard-view");
  const loginForm = document.getElementById("login-form");
  const codeInput = document.getElementById("pairing-code");
  const loginErr = document.getElementById("login-error");
  const logoutBtn = document.getElementById("logout-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const wsStatus = document.getElementById("ws-status");
  const pensRoot = document.getElementById("pens-root");
  let socket = null;

  function getToken() {
    return window.sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function setToken(tok) {
    if (tok) window.sessionStorage.setItem(TOKEN_KEY, tok);
    else window.sessionStorage.removeItem(TOKEN_KEY);
  }

  function showLogin(msg) {
    if (socket) { socket.close(); socket = null; }
    dashView.hidden = true;
    logoutBtn.hidden = true;
    loginView.hidden = false;
    if (msg) {
      loginErr.textContent = msg;
      loginErr.hidden = false;
    } else {
      loginErr.hidden = true;
    }
  }

  function renderSnapshot(snap) {
    pensRoot.textContent = "";
    const pens = (snap && Array.isArray(snap.pens)) ? snap.pens : [];
    if (pens.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No pens configured yet.";
      pensRoot.appendChild(p);
      return;
    }
    for (const pen of pens) {
      const card = document.createElement("section");
      card.className = "card";
      const h = document.createElement("h2");
      h.textContent = `${pen.pen_name || pen.pen_slug} (${pen.pen_slug}.${pen.pen_apex})`;
      card.appendChild(h);
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = `Status: ${pen.status} | Owner epoch: ${pen.owner_epoch} | GMK epoch: ${pen.gmk_epoch} | Seq: ${pen.head_seq}`;
      card.appendChild(meta);
      const counts = document.createElement("p");
      counts.textContent = `Members: ${(pen.members || []).length} | Sub-Pens: ${(pen.subpens || []).length} | Shares: ${(pen.shares || []).length}`;
      card.appendChild(counts);
      pensRoot.appendChild(card);
    }
  }

  function connectWs(token) {
    if (socket) socket.close();
    const wsUrl = `ws://${window.location.host}/api/ws`;
    socket = new WebSocket(wsUrl);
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
    socket.addEventListener("close", () => {
      wsStatus.textContent = "Disconnected";
    });
  }

  async function loadDashboard() {
    const token = getToken();
    if (!token) { showLogin(""); return; }
    const res = await fetch("/api/status", {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      setToken("");
      showLogin("Session expired. Enter a fresh pairing code.");
      return;
    }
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
"#;
