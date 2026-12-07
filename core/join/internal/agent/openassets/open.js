(() => {
  const app = document.getElementById('open-app');
  const card = document.getElementById('open-card');
  const statusPill = document.getElementById('status-pill');
  const statusText = document.getElementById('status-text');
  const timeoutNote = document.getElementById('timeout-note');
  const checkAgainBtn = document.getElementById('check-again');
  const copyPacBtn = document.getElementById('copy-pac');
  if (!app || !card) return;

  const homeURL = (app.dataset.homeUrl || '').trim();
  const pacURL = (app.dataset.pacUrl || '').trim();

  // Defense-in-depth: only navigate to an HTTPS home.<zone> URL rendered by the local agent.
  let validHome = '';
  try {
    const u = new URL(homeURL);
    if (u.protocol === 'https:' && u.hostname.startsWith('home.') && u.pathname === '/' && !u.search && !u.hash && !u.username && !u.password) {
      validHome = u.origin;
    }
  } catch (_) {}
  if (!validHome) {
    card.hidden = false;
    return;
  }

  const probeURL = validHome + '/hogman-32.png';
  const POLL_MS = 1500;
  const MAX_ATTEMPTS = 120;
  const PROBE_TIMEOUT_MS = 4000;
  let attempts = 0;
  let timerId = null;
  let stopped = false;

  const showCard = () => {
    card.hidden = false;
  };

  const setConnected = () => {
    stopped = true;
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
    if (statusPill) {
      statusPill.classList.remove('idle');
      statusPill.classList.add('connected');
    }
    if (statusText) statusText.textContent = 'Connected \u2014 opening your pen\u2026';
    if (timeoutNote) timeoutNote.hidden = true;
    if (checkAgainBtn) checkAgainBtn.hidden = true;
    window.location.replace(validHome);
  };

  const setTimedOut = () => {
    stopped = true;
    if (statusPill) statusPill.classList.add('idle');
    if (statusText) statusText.textContent = 'Waiting for you';
    if (timeoutNote) timeoutNote.hidden = false;
    if (checkAgainBtn) checkAgainBtn.hidden = false;
  };

  const probeOnce = async () => {
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    const abortId = ctrl ? setTimeout(() => ctrl.abort(), PROBE_TIMEOUT_MS) : null;
    try {
      await fetch(probeURL, {
        method: 'GET',
        mode: 'no-cors',
        cache: 'no-store',
        credentials: 'omit',
        signal: ctrl ? ctrl.signal : undefined,
      });
      return true;
    } catch (_) {
      return false;
    } finally {
      if (abortId !== null) clearTimeout(abortId);
    }
  };

  const tick = async () => {
    if (stopped) return;
    attempts += 1;
    const ok = await probeOnce();
    if (ok) {
      setConnected();
      return;
    }
    showCard();
    if (attempts >= MAX_ATTEMPTS) {
      setTimedOut();
      return;
    }
    timerId = setTimeout(tick, POLL_MS);
  };

  const startPolling = () => {
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
    stopped = false;
    attempts = 0;
    if (statusPill) statusPill.classList.remove('idle', 'connected');
    if (statusText) statusText.textContent = 'Waiting for browser setup\u2026';
    if (timeoutNote) timeoutNote.hidden = true;
    if (checkAgainBtn) checkAgainBtn.hidden = true;
    tick();
  };

  if (checkAgainBtn) {
    checkAgainBtn.addEventListener('click', () => {
      showCard();
      startPolling();
    });
  }

  if (copyPacBtn && pacURL) {
    copyPacBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(pacURL);
        copyPacBtn.textContent = 'Copied';
        setTimeout(() => { copyPacBtn.textContent = 'Copy proxy URL'; }, 1600);
      } catch (_) {}
    });
  }

  // Reveal the calm handoff card promptly if the initial reachability probe does not resolve right away.
  const revealTimer = setTimeout(() => {
    if (!stopped) showCard();
  }, 350);
  probeOnce().then(ok => {
    clearTimeout(revealTimer);
    if (ok) {
      setConnected();
      return;
    }
    showCard();
    attempts = 1;
    timerId = setTimeout(tick, POLL_MS);
  });
})();
