import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import {
  buildJoinCommands,
  buildLocalShareCommands,
  buildManualCommand,
  buildStartCommand,
  buildStartStdinCommand,
  buildWindowsManualCommand,
  buildWindowsStartCommand,
  buildWindowsStartStdinCommand,
  compactLinkArg,
  parseJoinHash,
  validateShareName,
  validateShareNote,
  validateShareTarget,
} from '../../join-page/commands.js';
import { initJoinPage } from '../../join-page/join.js';
import {
  buildConnectCommands,
  CONNECT_INSTALL_NOTE,
  CONNECT_PENLOCK_NOTE,
  CONNECT_PENLOCK_NOTE_WIN,
} from '../../portal/js/connect_commands.js';

const HOST = 'example.gate.hogman.network';

test('parseJoinHash accepts invite, device, and share links and rejects malformed/legacy hashes', () => {
  assert.deepEqual(parseJoinHash('#t=abc_123.XYZ-9', HOST), {
    ok: true,
    kind: 'invite',
    forShare: false,
    cleanLink: `https://${HOST}/join#t=abc_123.XYZ-9`,
  });

  assert.deepEqual(parseJoinHash('k=hskey-123', HOST), {
    ok: true,
    kind: 'device',
    forShare: false,
    cleanLink: `https://${HOST}/join#k=hskey-123`,
  });

  assert.deepEqual(parseJoinHash('k=hskey-123&for=share', HOST), {
    ok: true,
    kind: 'share',
    forShare: true,
    cleanLink: `https://${HOST}/join#k=hskey-123&for=share`,
  });

  // Invite token ignores for=share (only device keys can be share links).
  assert.deepEqual(parseJoinHash('t=inv1&for=share', HOST), {
    ok: true,
    kind: 'invite',
    forShare: false,
    cleanLink: `https://${HOST}/join#t=inv1`,
  });

  for (const [label, hash, host] of [
    ['legacy fp', 't=abc&fp=deadbeef', HOST],
    ['empty hash', '', HOST],
    ['empty token', 't=&for=share', HOST],
    ['both t and k', 't=abc&k=def', HOST],
    ['shell metachar in token', 't=abc;id', HOST],
    ['shell metachar in host', 't=abc', 'evil.com;id'],
  ]) {
    const res = parseJoinHash(hash, host);
    assert.equal(res.ok, false, `expected failure for ${label}`);
    assert.ok(res.error.length > 0, `expected error message for ${label}`);
  }
});

test('validateShareName, validateShareTarget, and validateShareNote match Go rules', () => {
  assert.deepEqual(validateShareName('  Photos  '), { ok: true, value: 'photos' });
  assert.deepEqual(validateShareName('app.sub-1'), { ok: true, value: 'app.sub-1' });
  for (const bad of ['', 'home', 'ns', 'ns1', 'admin', 'registrar', 'list', 'stop', '_acme-challenge.a', 'bad name', '-lead', 'a\nb']) {
    assert.equal(validateShareName(bad).ok, false, `expected invalid share name: ${JSON.stringify(bad)}`);
  }

  assert.deepEqual(validateShareTarget('8080'), { ok: true, value: '8080', kind: 'port' });
  assert.deepEqual(validateShareTarget('http://192.168.1.40/'), { ok: true, value: 'http://192.168.1.40', kind: 'url' });
  assert.deepEqual(validateShareTarget('http://[::1]:3000'), { ok: true, value: 'http://[::1]:3000', kind: 'url' });
  assert.deepEqual(validateShareTarget('unix:///run/app/app.sock'), { ok: true, value: 'unix:///run/app/app.sock', kind: 'unix' });
  assert.deepEqual(validateShareTarget('~/My Photos'), { ok: true, value: '~/My Photos', kind: 'folder' });
  assert.deepEqual(validateShareTarget('C:\\Photos'), { ok: true, value: 'C:\\Photos', kind: 'folder' });
  for (const bad of [
    '',
    '0',
    '70000',
    'http://user:pass@127.0.0.1:8080',
    'http://169.254.169.254/latest',
    'http://metadata.google.internal/',
    'http://8.8.8.8/',
    'http://[2001:4860:4860::8888]/',
    'ftp://192.168.1.10/files',
    'unix://relative.sock',
    '-rf',
    '8080\nid',
  ]) {
    assert.equal(validateShareTarget(bad).ok, false, `expected invalid share target: ${JSON.stringify(bad)}`);
  }

  assert.deepEqual(validateShareNote('  Family   photos  '), { ok: true, value: 'Family photos' });
  assert.equal(validateShareNote('line1\nline2').ok, false);
  assert.equal(validateShareNote('a'.repeat(141)).ok, false);
  assert.equal(validateShareNote('a'.repeat(140)).ok, true);
});

test('buildJoinCommands generates compact zsh-safe and PowerShell-safe start and manual commands', () => {
  const link = `https://${HOST}/join#k=hskey-TEST`;
  assert.equal(compactLinkArg(HOST, link), 'k=hskey-TEST');
  assert.equal(compactLinkArg('other.gate.example.com', link), link);

  const personalJoin = buildJoinCommands({ host: HOST, cleanLink: link, forShare: false, isWork: false });
  assert.equal(
    personalJoin.startCmd,
    `curl -fsS https://${HOST}/start | sh -s -- 'k=hskey-TEST'`,
  );
  assert.equal(
    personalJoin.manualCmd,
    `curl -fsS -o hogman "https://${HOST}/join/dl/hogman-$(uname -s)-$(uname -m)" && chmod +x hogman && ./hogman '${link}'`,
  );

  const shareLink = `https://${HOST}/join#k=hskey-TEST&for=share`;
  const personalShare = buildJoinCommands({ host: HOST, cleanLink: shareLink, forShare: true, isWork: false });
  assert.ok(personalShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share blog 8080`));
  assert.ok(personalShare.manualCmd.endsWith(`share blog 8080 '${shareLink}'`));

  const workShare = buildJoinCommands({ host: HOST, cleanLink: shareLink, forShare: true, isWork: true });
  assert.ok(workShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share cooler-1 http://192.168.1.40`));
  assert.ok(workShare.manualCmd.endsWith(`share cooler-1 http://192.168.1.40 '${shareLink}'`));

  // Custom share with tilde path, spaces, apostrophe, and --private-name.
  const customShare = buildJoinCommands({
    host: HOST,
    cleanLink: shareLink,
    forShare: true,
    share: { name: 'photos', target: '~/My Photos', privateName: false, note: "Mom's pics" },
  });
  assert.equal(customShare.ok, true);
  assert.ok(customShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share photos ~/'My Photos' --note='Mom'\\''s pics'`));
  assert.ok(customShare.manualCmd.endsWith(`share photos ~/'My Photos' --note='Mom'\\''s pics' '${shareLink}'`));
  assert.ok(customShare.winStartCmd.endsWith(`'k=hskey-TEST&for=share' 'share' 'photos' ($HOME + '\\My Photos') '--note=Mom''s pics' }`));

  const privateShare = buildJoinCommands({
    host: HOST,
    cleanLink: shareLink,
    forShare: true,
    share: { name: '', target: '3000', privateName: true, note: 'Internal status' },
  });
  assert.equal(privateShare.ok, true);
  assert.ok(privateShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share --private-name 3000 --note='Internal status'`));
  assert.ok(privateShare.winStartCmd.endsWith(`'k=hskey-TEST&for=share' 'share' '--private-name' '3000' '--note=Internal status' }`));

  // Local share helper for home.<pen> #host.
  const localShare = buildLocalShareCommands({ name: 'photos', target: '~/Photos', note: 'Trips', pen: 'bobo' });
  assert.equal(localShare.ok, true);
  assert.equal(localShare.unixCmd, `~/hogman share --pen bobo photos ~/Photos --note='Trips'`);
  assert.equal(localShare.winCmd, `& "$env:USERPROFILE\\hogman.exe" 'share' '--pen' 'bobo' 'photos' ($HOME + '\\Photos') '--note=Trips'`);

  // PowerShell single-quote escaping MUST double ASCII ' and all four Unicode
  // curly single-quote delimiters (U+2018, U+2019, U+201A, U+201B) in notes,
  // regular folder paths, and ~\ paths.
  for (const [label, ch] of [
    ['ASCII apostrophe', "'"],
    ['left single quote U+2018', '\u2018'],
    ['right single quote U+2019', '\u2019'],
    ['low-9 single quote U+201A', '\u201A'],
    ['high-reversed-9 quote U+201B', '\u201B'],
  ]) {
    const dbl = ch + ch;
    const payload = `Bob${ch}s blog${ch}; Write-Host PWNED; ${ch}`;
    const winDir = buildLocalShareCommands({
      name: 'blog',
      target: `C:\\Bob${ch}s Photos`,
      note: payload,
    });
    assert.equal(winDir.ok, true, label);
    assert.ok(winDir.winCmd.includes(`'C:\\Bob${dbl}s Photos'`), `folder failed for ${label}: ${winDir.winCmd}`);
    assert.ok(
      winDir.winCmd.includes(`'--note=Bob${dbl}s blog${dbl}; Write-Host PWNED; ${dbl}'`),
      `note failed for ${label}: ${winDir.winCmd}`,
    );

    const tildeDir = buildLocalShareCommands({
      name: 'blog',
      target: `~\\Bob${ch}s Photos`,
      note: payload,
    });
    assert.equal(tildeDir.ok, true, label);
    assert.ok(
      tildeDir.winCmd.includes(`($HOME + '\\Bob${dbl}s Photos')`),
      `tilde folder failed for ${label}: ${tildeDir.winCmd}`,
    );
  }

  // Direct helpers match buildJoinCommands output.
  assert.equal(buildStartCommand(HOST, link), personalJoin.startCmd);
  assert.equal(buildStartStdinCommand(HOST), personalJoin.startStdinCmd);
  assert.equal(buildManualCommand(HOST, link), personalJoin.manualCmd);
  assert.equal(buildWindowsStartCommand(HOST, link), personalJoin.winStartCmd);
  assert.equal(buildWindowsStartStdinCommand(HOST), personalJoin.winStartStdinCmd);
  assert.equal(buildWindowsManualCommand(HOST, link), personalJoin.winManualCmd);

  // --link-stdin / -LinkStdin forms keep the secret key completely out of the command line.
  assert.equal(
    customShare.startStdinCmd,
    `curl -fsS https://${HOST}/start | sh -s -- --link-stdin share photos ~/'My Photos' --note='Mom'\\''s pics'`,
  );
  assert.equal(
    customShare.winStartStdinCmd,
    `$s = curl.exe -fsS 'https://${HOST}/start.ps1' | Out-String; if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) -LinkStdin 'share' 'photos' ($HOME + '\\My Photos') '--note=Mom''s pics' }`,
  );
  assert.ok(!customShare.startStdinCmd.includes('hskey-TEST'), 'startStdinCmd must not embed secret key');
  assert.ok(!customShare.winStartStdinCmd.includes('hskey-TEST'), 'winStartStdinCmd must not embed secret key');

  // Windows PowerShell commands enforce no-redirect curl.exe -fsS, avoid PS 5.1-incompatible '&&',
  // rely on baked-in host pin inside /start.ps1, and quote arguments cleanly.
  for (const cmd of [
    personalJoin.winStartCmd,
    personalJoin.winStartStdinCmd,
    personalJoin.winManualCmd,
    personalShare.winStartCmd,
    personalShare.winStartStdinCmd,
    personalShare.winManualCmd,
    workShare.winStartCmd,
    workShare.winStartStdinCmd,
    workShare.winManualCmd,
    customShare.winStartCmd,
    customShare.winStartStdinCmd,
    customShare.winManualCmd,
    privateShare.winStartCmd,
    privateShare.winStartStdinCmd,
    privateShare.winManualCmd,
  ]) {
    assert.ok(cmd.includes('curl.exe -fsS '), `missing no-redirect curl.exe -fsS in: ${cmd}`);
    assert.ok(!cmd.includes('-fsSL'), `must not follow redirects in: ${cmd}`);
    assert.ok(!cmd.includes('-ExpectedHost'), `host pin is baked into /start.ps1, omit -ExpectedHost in: ${cmd}`);
    assert.ok(!cmd.includes('&&'), `Windows PowerShell 5.1 does not support '&&': ${cmd}`);
  }
  assert.ok(personalJoin.winStartCmd.includes(`'https://${HOST}/start.ps1'`));
  assert.ok(personalJoin.winStartCmd.includes(`'k=hskey-TEST'`));
  assert.ok(personalShare.winStartCmd.endsWith(`'k=hskey-TEST&for=share' 'share' 'blog' '8080' }`));
  assert.ok(workShare.winStartCmd.endsWith(`'k=hskey-TEST&for=share' 'share' 'cooler-1' 'http://192.168.1.40' }`));
  assert.ok(personalJoin.winManualCmd.includes('hogman-windows-$a.exe'));
  assert.ok(personalShare.winManualCmd.includes(`.\\hogman.exe 'share' 'blog' '8080' '${shareLink}'`));
  assert.ok(workShare.winManualCmd.includes(`.\\hogman.exe 'share' 'cooler-1' 'http://192.168.1.40' '${shareLink}'`));
});

function makeJoinDOM() {
  const elems = new Map();
  const presets = [
    { dataset: { preset: 'port' }, onclick: null },
    { dataset: { preset: 'folder' }, onclick: null },
    { dataset: { preset: 'lan' }, onclick: null },
  ];
  const makeEl = id => {
    const classes = new Set();
    const el = {
      id,
      textContent: '',
      value: '',
      checked: false,
      disabled: false,
      placeholder: '',
      hidden: id === 'err' || id === 'main' || id === 'share-builder' || id === 'copy-toast',
      dataset: {},
      classList: {
        add: c => classes.add(c),
        remove: c => classes.delete(c),
        toggle: (c, force) => { if (force === undefined ? !classes.has(c) : force) classes.add(c); else classes.delete(c); },
        contains: c => classes.has(c),
      },
      onclick: null,
      oninput: null,
      onchange: null,
      setAttribute() {},
      replaceChildren() {},
    };
    elems.set(id, el);
    return el;
  };
  for (const id of [
    'err', 'what', 'cmd', 'cmd-manual', 'manual', 'proxy-note', 'proxy-zone', 'vpn-note', 'vpn-zone',
    'win-cmd', 'win-cmd-manual', 'win-manual', 'win-proxy-note', 'win-proxy-zone', 'win-vpn-note', 'win-vpn-zone',
    'win-expect-head', 'win-expect-intro', 'win-copy', 'win-copied',
    'expect-head', 'expect-intro', 'cert-wait', 'mobile-pen-code', 'lead', 'unix-panel', 'win-panel', 'join-details',
    'share-details', 'sums-line', 'copy', 'copied', 'redeem', 'title', 'main', 'copy-toast',
    'share-builder', 'share-name-row', 'share-name', 'share-preview', 'share-name-err',
    'share-private', 'share-target', 'share-target-err', 'share-note-label', 'share-note', 'share-note-err',
  ]) {
    makeEl(id);
  }
  const doc = {
    documentElement: { dataset: {} },
    title: '',
    getElementById: id => elems.get(id) || null,
    querySelector: () => null,
    querySelectorAll: sel => (sel === '#share-presets button' ? presets : []),
    createElement: tag => ({ tag }),
    createTextNode: text => ({ text }),
  };
  return { doc, elems, presets };
}

test('initJoinPage tolerates a throwing sessionStorage getter when storage is omitted', async () => {
  const { doc, elems } = makeJoinDOM();

  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    get() {
      throw new Error('SecurityError: storage blocked');
    },
  });
  let replacedPath = null;
  try {
    await initJoinPage({
      doc,
      loc: { hash: '#t=abc123', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', clipboard: { writeText: async () => {} } },
      hist: { replaceState: (_s, _t, path) => { replacedPath = path; } },
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
      }),
    });
  } finally {
    if (prevDesc) Object.defineProperty(globalThis, 'sessionStorage', prevDesc);
    else delete globalThis.sessionStorage;
  }

  assert.equal(replacedPath, '/join');
  assert.equal(elems.get('err').hidden, true);
  assert.equal(elems.get('err').textContent, '');
  assert.equal(elems.get('main').hidden, false);
  assert.equal(elems.get('share-builder').hidden, true);
  assert.ok(elems.get('cmd').textContent.includes(`'t=abc123'`));
  assert.ok(elems.get('cmd-manual').textContent.includes(`https://${HOST}/join#t=abc123`));
  assert.equal(elems.get('title').textContent, 'Join demo.pens.hogman.network');
  assert.equal(elems.get('proxy-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('vpn-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('win-proxy-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('win-vpn-zone').textContent, 'demo.pens.hogman.network');
  assert.ok(elems.get('win-cmd').textContent.includes(`https://${HOST}/start.ps1`));
  assert.ok(elems.get('win-cmd').textContent.includes(`'t=abc123'`));
});

test('initJoinPage selects Windows panel on Windows UA and copies PowerShell command', async () => {
  const { doc, elems } = makeJoinDOM();

  let copiedText = '';
  await initJoinPage({
    doc,
    loc: { hash: '#t=win123', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      clipboard: { writeText: async text => { copiedText = text; } },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
    }),
  });

  assert.equal(elems.get('unix-panel').hidden, true);
  assert.equal(elems.get('win-panel').hidden, false);
  assert.equal(elems.get('lead').hidden, false);
  assert.ok(elems.get('lead').textContent.includes('PowerShell'));
  assert.equal(elems.get('join-details').hidden, false);
  assert.equal(elems.get('sums-line').hidden, false);
  await elems.get('win-copy').onclick();
  assert.equal(copiedText, elems.get('win-cmd').textContent);
  assert.equal(elems.get('win-copied').textContent, 'Copied.');
  assert.equal(elems.get('win-copy').textContent, 'Copied');
  assert.equal(elems.get('copy-toast').hidden, false);
  assert.equal(elems.get('copy-toast').textContent, 'Copied to clipboard');
  assert.equal(elems.get('copy-toast').classList.contains('is-error'), false);
});

test('initJoinPage shows interactive share builder for for=share links and disables copy until valid', async () => {
  const { doc, elems, presets } = makeJoinDOM();
  let copiedText = '';

  await initJoinPage({
    doc,
    loc: { hash: '#k=sharekey123&for=share', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
      clipboard: { writeText: async text => { copiedText = text; } },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
    }),
  });

  // Builder visible, manual box visible, copy disabled until name & target are entered.
  assert.equal(elems.get('share-builder').hidden, false);
  assert.equal(elems.get('manual').hidden, false);
  assert.equal(elems.get('copy').disabled, true);
  assert.equal(elems.get('win-copy').disabled, true);
  assert.ok(!elems.get('cmd').textContent.includes('blog 8080'));

  // Reserved name shows error and keeps copy disabled.
  elems.get('share-name').value = 'home';
  elems.get('share-name').oninput();
  assert.equal(elems.get('share-name-err').hidden, false);
  assert.equal(elems.get('copy').disabled, true);

  // Valid name + preset folder + note enables copy and updates both commands.
  elems.get('share-name').value = 'photos';
  elems.get('share-name').oninput();
  presets[1].onclick(); // Folder -> ~/Photos
  elems.get('share-note').value = "Mom's pics";
  elems.get('share-note').oninput();

  assert.equal(elems.get('share-name-err').hidden, true);
  assert.equal(elems.get('share-target-err').hidden, true);
  assert.equal(elems.get('copy').disabled, false);
  assert.ok(elems.get('share-preview').textContent.includes('https://photos.demo.pens.hogman.network'));
  assert.ok(elems.get('cmd').textContent.endsWith(`'k=sharekey123&for=share' share photos ~/Photos --note='Mom'\\''s pics'`));
  assert.ok(elems.get('win-cmd').textContent.endsWith(`'k=sharekey123&for=share' 'share' 'photos' ($HOME + '\\Photos') '--note=Mom''s pics' }`));

  await elems.get('copy').onclick();
  assert.equal(copiedText, elems.get('cmd').textContent);
  assert.equal(elems.get('copied').textContent, 'Copied.');
  assert.equal(elems.get('copy').textContent, 'Copied');
  assert.equal(elems.get('copy-toast').hidden, false);
  assert.equal(elems.get('copy-toast').textContent, 'Copied to clipboard');

  // Private random name hides name row and allows empty name.
  elems.get('share-name').value = '';
  elems.get('share-private').checked = true;
  elems.get('share-private').onchange();
  assert.equal(elems.get('share-name-row').hidden, true);
  assert.equal(elems.get('copy').disabled, false);
  assert.ok(elems.get('cmd').textContent.includes('share --private-name ~/Photos'));
});

test('join-page extension install buttons and copy use same-origin icon and official store URLs', () => {
  const html = fs.readFileSync(new URL('../../join-page/index.html', import.meta.url), 'utf8');
  assert.match(html, /id="copy-toast"[^>]*role="status"[^>]*aria-live="polite"[^>]*hidden/);
  const joinJS = fs.readFileSync(new URL('../../join-page/join.js', import.meta.url), 'utf8');
  const chromeURL = 'https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk';
  const firefoxURL = 'https://addons.mozilla.org/firefox/addon/hogman/';
  assert.ok(!html.includes('nothing else to set'), 'join-page must not claim nothing else to set');
  assert.ok(!html.includes('maxlength='), 'join-page must not use HTML maxlength (validate instead of truncating)');
  assert.ok(!html.includes('Windows support is coming soon'), 'join-page Windows tab must be active');
  assert.ok(!html.includes('Firefox: coming soon'), 'join-page must not say Firefox: coming soon');
  assert.ok(!joinJS.includes('Firefox: coming soon'), 'join.js must not say Firefox: coming soon');
  assert.ok(!html.includes('Mullvad') && !joinJS.includes('Mullvad'), 'join-page must not mention Mullvad');
  assert.ok(html.includes('href="/start.ps1"'), 'join-page Windows tab must link to /start.ps1');
  assert.ok(
    html.includes(`<a class="ext-btn" href="${chromeURL}" target="_blank" rel="noopener noreferrer">`),
    'join-page must render a real anchor button pointing to the official Chrome Web Store URL',
  );
  assert.ok(
    html.includes(`<a class="ext-btn" href="${firefoxURL}" target="_blank" rel="noopener noreferrer">`),
    'join-page must render a real anchor button pointing to the official Firefox Add-ons URL',
  );
  assert.ok(
    html.includes('<img class="ext-btn-icon" src="/join/assets/hogman-icon.webp" width="32" height="32" alt="">'),
    'join-page extension buttons must use the same-origin Hogman icon with empty alt',
  );
  assert.ok(html.includes('<p class="note-head" id="expect-head">One-time browser setup (required)</p>'));
  assert.ok(html.includes('<p class="note-head" id="win-expect-head">One-time browser setup (required)</p>'));
  assert.ok(html.includes('<span class="ext-btn-title">Add to Chrome</span>'));
  assert.ok(html.includes('<span class="ext-btn-title">Add to Firefox</span>'));
  assert.ok(html.includes('Available on Firefox Add-ons (AMO).'));
  assert.ok(!html.includes('v0.1.1'), 'join-page must not hardcode stale extension version numbers');
  assert.ok(html.includes('id="expect-intro"'));
  assert.ok(html.includes('id="win-expect-intro"'));
  assert.ok(html.includes('open its popup and turn on <code id="proxy-zone">this pen</code>. No proxy settings needed'));
  assert.ok(html.includes('open its popup and turn on <code id="vpn-zone">this pen</code>'));
  assert.ok(html.includes('open its popup and turn on <code id="win-proxy-zone">this pen</code>. No proxy settings needed'));
  assert.ok(html.includes('open its popup and turn on <code id="win-vpn-zone">this pen</code>'));
  assert.ok(joinJS.includes(firefoxURL), 'join.js work-theme VPN notes must link to official Firefox Add-ons URL');
});

test('parseJoinHash and buildJoinCommands handle #c= pen codes with strict no-redirect curl and existing-install commands', () => {
  const parsed = parseJoinHash('#c=K7M4-O9I2-L3W8', HOST);
  assert.deepEqual(parsed, {
    ok: true,
    kind: 'pen_code',
    forShare: false,
    cleanLink: `https://${HOST}/join#c=k7m4-0912-13w8`,
    code: 'k7m4-0912-13w8',
    shortJoin: 'example/k7m4-0912-13w8',
  });

  // Self-hosted / custom gate host preserves full hostname in shortJoin.
  const custom = parseJoinHash('#c=k7m4p9x2q3w8', 'gate.example.org');
  assert.equal(custom.ok, true);
  assert.equal(custom.shortJoin, 'gate.example.org/k7m4-p9x2-q3w8');

  for (const [label, hash] of [
    ['empty c', 'c='],
    ['invalid char u', 'c=k7m4-p9x2-q3wu'],
    ['c with for=share', 'c=k7m4-p9x2-q3w8&for=share'],
    ['c mixed with t', 'c=k7m4-p9x2-q3w8&t=abc'],
    ['c mixed with k', 'c=k7m4-p9x2-q3w8&k=def'],
  ]) {
    const res = parseJoinHash(hash, HOST);
    assert.equal(res.ok, false, `expected failure for ${label}`);
  }

  const cmds = buildJoinCommands({ host: HOST, cleanLink: parsed.cleanLink, forShare: false, isWork: false });
  assert.equal(cmds.ok, true);
  assert.equal(
    cmds.startCmd,
    `curl -fsS https://${HOST}/start | sh -s -- c=k7m4-0912-13w8`,
  );
  assert.ok(!cmds.startCmd.includes('-fsSL'), 'pen-code startCmd must not follow redirects');
  assert.ok(!cmds.winStartCmd.includes('-fsSL'), 'pen-code winStartCmd must not follow redirects');
  assert.ok(!cmds.startCmd.includes('HOGMAN_EXPECTED_HOST'), 'startCmd relies on baked host pin');
  assert.ok(cmds.winStartCmd.includes(`curl.exe -fsS 'https://${HOST}/start.ps1'`));
  assert.ok(cmds.winStartCmd.includes(`'c=k7m4-0912-13w8'`));
  assert.equal(cmds.existingCmd, '~/hogman join example/k7m4-0912-13w8');
  assert.equal(cmds.winExistingCmd, `& "$env:USERPROFILE\\hogman.exe" join 'example/k7m4-0912-13w8'`);
});

test('parseJoinHash and buildJoinCommands handle short one-time #d=, #i=, #s= codes and &fresh=1', () => {
  const dev = parseJoinHash('#d=K7M4-O9I2-L3W8&fresh=1', HOST);
  assert.deepEqual(dev, {
    ok: true,
    kind: 'device',
    forShare: false,
    cleanLink: `https://${HOST}/join#d=k7m4-0912-13w8`,
    code: 'k7m4-0912-13w8',
    shortJoin: 'example/k7m4-0912-13w8',
    fresh: true,
  });
  assert.ok(!dev.cleanLink.includes('fresh=1'), 'cleanLink must strip fresh=1');

  const inv = parseJoinHash('#i=k7m4-p9x2-q3w8&fresh=1', HOST);
  assert.equal(inv.ok, true);
  assert.equal(inv.kind, 'invite');
  assert.equal(inv.fresh, undefined, 'fresh=1 only applies to owner device links');

  const srv = parseJoinHash('#s=k7m4-p9x2-q3w8', HOST);
  assert.deepEqual(srv, {
    ok: true,
    kind: 'share',
    forShare: true,
    cleanLink: `https://${HOST}/join#s=k7m4-p9x2-q3w8`,
    code: 'k7m4-p9x2-q3w8',
    shortJoin: 'example/k7m4-p9x2-q3w8',
  });

  for (const [label, hash] of [
    ['d with for=share', 'd=k7m4-p9x2-q3w8&for=share'],
    ['i with for=share', 'i=k7m4-p9x2-q3w8&for=share'],
    ['d mixed with s', 'd=k7m4-p9x2-q3w8&s=k7m4-p9x2-q3w8'],
    ['bad Crockford char u', 's=k7m4-p9x2-q3wu'],
  ]) {
    assert.equal(parseJoinHash(hash, HOST).ok, false, `expected failure for ${label}`);
  }

  const devCmds = buildJoinCommands({ host: HOST, cleanLink: dev.cleanLink, forShare: false });
  assert.equal(devCmds.startCmd, `curl -fsS https://${HOST}/start | sh -s -- d=k7m4-0912-13w8`);
  assert.equal(devCmds.existingCmd, '~/hogman join example/k7m4-0912-13w8');
  assert.equal(devCmds.winExistingCmd, `& "$env:USERPROFILE\\hogman.exe" join 'example/k7m4-0912-13w8'`);

  const srvCmds = buildJoinCommands({
    host: HOST,
    cleanLink: srv.cleanLink,
    forShare: true,
    share: { name: 'photos', target: '~/Photos', privateName: false, note: '' },
  });
  assert.equal(srvCmds.ok, true);
  assert.equal(srvCmds.startCmd, `curl -fsS https://${HOST}/start | sh -s -- s=k7m4-p9x2-q3w8 share photos ~/Photos`);
  assert.equal(srvCmds.existingCmd, '~/hogman share photos ~/Photos --link-stdin');
  assert.equal(
    srvCmds.winExistingCmd,
    `& "$env:USERPROFILE\\hogman.exe" 'share' 'photos' ($HOME + '\\Photos') '--link-stdin'`,
  );

  // Placeholder mode allows blank Name/Port while still rejecting malformed non-empty fields.
  const blankCmds = buildJoinCommands({
    host: HOST,
    cleanLink: srv.cleanLink,
    forShare: true,
    share: { name: '', target: '', privateName: false, note: '' },
    allowPlaceholders: true,
  });
  assert.equal(blankCmds.ok, true);
  assert.equal(blankCmds.existingCmd, '~/hogman share <name> <port> --link-stdin');
  assert.equal(blankCmds.startStdinCmd, `curl -fsS https://${HOST}/start | sh -s -- --link-stdin share <name> <port>`);
  assert.equal(
    blankCmds.winExistingCmd,
    `& "$env:USERPROFILE\\hogman.exe" 'share' '<name>' '<port>' '--link-stdin'`,
  );
  assert.ok(!blankCmds.existingCmd.includes('k7m4-p9x2-q3w8'));
  assert.ok(!blankCmds.startStdinCmd.includes('k7m4-p9x2-q3w8'));
  const badBlank = buildJoinCommands({
    host: HOST,
    cleanLink: srv.cleanLink,
    forShare: true,
    share: { name: 'BAD!', target: '', privateName: false, note: '' },
    allowPlaceholders: true,
  });
  assert.equal(badBlank.ok, false);
  assert.ok(badBlank.errors.name);
});

test('initJoinPage shows #fresh-banner for &fresh=1 owner redirects and exposes --code existing commands for #s=', async () => {
  const { doc, elems, presets } = makeJoinDOM();
  for (const id of [
    'fresh-banner', 'unix-existing-box', 'cmd-existing', 'copy-existing', 'copied-existing',
    'win-existing-box', 'win-cmd-existing', 'win-copy-existing', 'win-copied-existing',
  ]) {
    elems.set(id, {
      id,
      textContent: '',
      hidden: id === 'fresh-banner' || id.endsWith('-existing-box'),
      children: [],
      onclick: null,
      setAttribute() {},
      replaceChildren(...nodes) {
        this.children = nodes;
        this.textContent = nodes.map(n => n.textContent ?? n.text ?? '').join('');
      },
    });
  }

  let replacedPath = null;
  await initJoinPage({
    doc,
    loc: { hash: '#d=k7m4-p9x2-q3w8&fresh=1', host: HOST, pathname: '/join' },
    nav: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', clipboard: { writeText: async () => {} } },
    storage: null,
    hist: { replaceState: (_s, _t, p) => { replacedPath = p; } },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'example.pens.hogman.network', theme: '' }),
    }),
  });
  assert.equal(replacedPath, '/join');
  assert.equal(elems.get('fresh-banner').hidden, false);
  assert.match(elems.get('fresh-banner').textContent, /Your pen example\.pens\.hogman\.network is ready/);
  assert.match(elems.get('fresh-banner').textContent, /backup copy.*email/i);
  assert.equal(elems.get('unix-existing-box').hidden, false);
  assert.equal(elems.get('cmd-existing').textContent, '~/hogman join example/k7m4-p9x2-q3w8');
  assert.ok(!elems.get('cmd').textContent.includes('fresh=1'));

  // Now verify #s= share builder also reveals unix-existing-box with --link-stdin (no secret in argv) once valid.
  const dom2 = makeJoinDOM();
  for (const id of ['fresh-banner', 'unix-existing-box', 'cmd-existing', 'win-existing-box', 'win-cmd-existing']) {
    dom2.elems.set(id, { id, textContent: '', hidden: true, onclick: null, setAttribute() {}, replaceChildren() {} });
  }
  await initJoinPage({
    doc: dom2.doc,
    loc: { hash: '#s=k7m4-p9x2-q3w8', host: HOST, pathname: '/join' },
    nav: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', clipboard: { writeText: async () => {} } },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'example.pens.hogman.network', theme: '' }),
    }),
  });
  assert.equal(dom2.elems.get('fresh-banner').hidden, true);
  assert.equal(dom2.elems.get('unix-existing-box').hidden, true);
  dom2.elems.get('share-name').value = 'photos';
  dom2.elems.get('share-name').oninput();
  dom2.presets[1].onclick();
  assert.equal(dom2.elems.get('unix-existing-box').hidden, false);
  assert.equal(dom2.elems.get('cmd-existing').textContent, '~/hogman share photos ~/Photos --link-stdin');
  assert.equal(dom2.elems.get('cmd').textContent, `curl -fsS https://${HOST}/start | sh -s -- s=k7m4-p9x2-q3w8 share photos ~/Photos`);
});

test('initJoinPage renders mobile QR pen-code card on phones and desktop pen-code controls on desktop', async () => {
  // Mobile phone scanning a pen-code QR gets friendly copy + Copy code / Copy link instead of red error.
  {
    const { doc, elems } = makeJoinDOM();
    for (const id of [
      'mobile-pen-code', 'mobile-pen-code-lead', 'mobile-pen-code-val',
      'mobile-pen-code-cmd-arg', 'mobile-copy-code', 'mobile-copy-link', 'mobile-copied',
    ]) {
      elems.set(id, { id, textContent: '', hidden: id === 'mobile-pen-code', onclick: null, setAttribute() {}, replaceChildren() {} });
    }
    const copied = [];
    let replacedPath = null;
    await initJoinPage({
      doc,
      loc: { hash: '#c=k7m4-p9x2-q3w8', host: HOST, pathname: '/join' },
      nav: {
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)',
        clipboard: { writeText: async t => copied.push(t) },
      },
      storage: null,
      hist: { replaceState: (_s, _t, p) => { replacedPath = p; } },
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ zone: 'example.pens.hogman.network', theme: '' }),
      }),
    });
    assert.equal(replacedPath, '/join');
    assert.equal(elems.get('err').hidden, true);
    assert.equal(elems.get('main').hidden, true);
    assert.equal(elems.get('mobile-pen-code').hidden, false);
    assert.equal(elems.get('mobile-pen-code-val').textContent, 'example/k7m4-p9x2-q3w8');
    await elems.get('mobile-copy-code').onclick();
    await elems.get('mobile-copy-link').onclick();
    assert.deepEqual(copied, ['example/k7m4-p9x2-q3w8', `https://${HOST}/join#c=k7m4-p9x2-q3w8`]);
  }

  // Desktop Work pen code shows existing-install shortcut, 15m note, and Work "join code" terminology.
  {
    const { doc, elems } = makeJoinDOM();
    for (const id of [
      'unix-existing-box', 'cmd-existing', 'copy-existing', 'copied-existing',
      'win-existing-box', 'win-cmd-existing', 'win-copy-existing', 'win-copied-existing',
      'key-warn', 'win-key-warn', 'pen-code-device-note',
      'brand-link', 'brand-name', 'brand-tag', 'gate-pill', 'nav-links', 'foot-tagline', 'foot-links',
    ]) {
      elems.set(id, { id, textContent: '', hidden: false, onclick: null, setAttribute() {}, replaceChildren() {}, append() {} });
    }
    let copied = '';
    await initJoinPage({
      doc,
      loc: { hash: '#c=k7m4-p9x2-q3w8', host: HOST, pathname: '/join' },
      nav: {
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
        clipboard: { writeText: async t => { copied = t; } },
      },
      storage: null,
      hist: { replaceState() {} },
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ zone: 'example.pens.hogman.network', theme: 'work' }),
      }),
    });
    assert.equal(elems.get('main').hidden, false);
    assert.equal(elems.get('unix-existing-box').hidden, false);
    assert.equal(elems.get('cmd-existing').textContent, '~/hogman join example/k7m4-p9x2-q3w8');
    assert.equal(elems.get('pen-code-device-note').hidden, false);
    assert.match(elems.get('what').textContent, /join code.*pick a handle/i);
    assert.match(elems.get('key-warn').textContent, /reusable join code/i);
    await elems.get('copy-existing').onclick();
    assert.equal(copied, '~/hogman join example/k7m4-p9x2-q3w8');
  }
});

test('commands.js validates host in builders and enforces PS 5.1 argv safety for quotes and trailing backslashes', () => {
  for (const badHost of ['', '-bad.example', '..evil.example', 'a..b.example', 'evil.example/path', 'evil.example;id']) {
    assert.throws(() => buildStartCommand(badHost, `https://${HOST}/join#t=abc`), /invalid host/);
    assert.throws(() => buildStartStdinCommand(badHost), /invalid host/);
    assert.throws(() => buildManualCommand(badHost, `https://${HOST}/join#t=abc`), /invalid host/);
    assert.throws(() => buildWindowsStartCommand(badHost, `https://${HOST}/join#t=abc`), /invalid host/);
    assert.throws(() => buildWindowsStartStdinCommand(badHost), /invalid host/);
    assert.throws(() => buildWindowsManualCommand(badHost, `https://${HOST}/join#t=abc`), /invalid host/);
  }

  // Trailing backslash on non-root folder is normalized cleanly; bare drive root and embedded " are rejected.
  const winFolder = validateShareTarget('C:\\My Photos\\');
  assert.equal(winFolder.ok, true);
  assert.equal(winFolder.value, 'C:\\My Photos');
  assert.equal(validateShareTarget('C:\\').ok, false);
  assert.equal(validateShareTarget('C:\\My "Bad" Photos').ok, false);
  assert.equal(validateShareNote('Say "hi"').ok, false);
});

test('initJoinPage validates hash before writing sessionStorage, clears stale secrets, hides forShare intro, and checks mobile cert_mode', async () => {
  const saved = new Map([['hogman-link', 'k=stale-secret']]);
  const storage = {
    getItem: k => (saved.has(k) ? saved.get(k) : null),
    setItem: (k, v) => saved.set(k, v),
    removeItem: k => saved.delete(k),
  };

  // Invalid hash must clear stale secret and never write invalid hash to sessionStorage.
  {
    const { doc, elems } = makeJoinDOM();
    await initJoinPage({
      doc,
      loc: { hash: '#bad=malicious', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (Macintosh)', clipboard: { writeText: async () => {} } },
      storage,
      hist: { replaceState() {} },
      fetchFn: async () => ({ ok: true, json: async () => ({ zone: 'demo.pens.hogman.network' }) }),
    });
    assert.equal(saved.has('hogman-link'), false, 'invalid fragment must clear stale sessionStorage secret');
    assert.equal(elems.get('err').hidden, false);
  }

  // Valid hash writes only sanitized canonical fragment and hides expect-intro in forShare mode.
  {
    const { doc, elems } = makeJoinDOM();
    await initJoinPage({
      doc,
      loc: { hash: '#s=K7M4-O9I2-L3W8&junk=1', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (Macintosh)', clipboard: { writeText: async () => {} } },
      storage,
      hist: { replaceState() {} },
      fetchFn: async () => ({ ok: true, json: async () => ({ zone: 'demo.pens.hogman.network', cert_mode: 'public' }) }),
    });
    assert.equal(saved.get('hogman-link'), 's=k7m4-0912-13w8', 'must persist sanitized canonical fragment only');
    assert.equal(elems.get('expect-intro').hidden, true);
    assert.equal(elems.get('win-expect-intro').hidden, true);
  }

  // Mobile short-code flow enforces cert_mode === 'public' and renders #cert-wait.
  {
    const { doc, elems } = makeJoinDOM();
    await initJoinPage({
      doc,
      loc: { hash: '#c=k7m4-p9x2-q3w8', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)', clipboard: { writeText: async () => {} } },
      storage: null,
      hist: { replaceState() {} },
      fetchFn: async () => ({
        ok: true,
        json: async () => ({
          zone: 'demo.pens.hogman.network',
          cert_mode: 'public',
          home_cert: { state: 'issuing' },
        }),
      }),
    });
    assert.equal(elems.get('cert-wait').hidden, false);
    assert.match(elems.get('cert-wait').textContent, /still being issued/);

    const bad = makeJoinDOM();
    await initJoinPage({
      doc: bad.doc,
      loc: { hash: '#c=k7m4-p9x2-q3w8', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)', clipboard: { writeText: async () => {} } },
      storage: null,
      hist: { replaceState() {} },
      fetchFn: async () => ({
        ok: true,
        json: async () => ({ zone: 'demo.pens.hogman.network', cert_mode: 'unknown' }),
      }),
    });
    assert.equal(bad.elems.get('err').hidden, false);
    assert.equal(bad.elems.get('mobile-pen-code').hidden, true);
  }
});

test('portal connect_commands leads portal codes with --no-console, emits zero --link-stdin connect/argv secrets/--allow-node, and documents hogman lock connect-code -> hogman connect', () => {
  const cmds = buildConnectCommands({ host: HOST });
  assert.equal(cmds.unixPortalCmd, '~/hogman connect --no-console');
  assert.equal(cmds.winPortalCmd, '& "$env:USERPROFILE\\hogman.exe" connect --no-console');
  assert.equal(cmds.unixCmd, '~/hogman connect');
  assert.equal(cmds.winCmd, '& "$env:USERPROFILE\\hogman.exe" connect');
  assert.equal(cmds.unixNoConsoleCmd, '~/hogman connect --no-console');
  assert.equal(cmds.winNoConsoleCmd, '& "$env:USERPROFILE\\hogman.exe" connect --no-console');
  assert.equal(cmds.unixInstallCmd, undefined);
  assert.equal(cmds.winInstallCmd, undefined);
  assert.equal(cmds.installNote, CONNECT_INSTALL_NOTE);
  for (const val of [...Object.values(cmds), CONNECT_PENLOCK_NOTE, CONNECT_PENLOCK_NOTE_WIN]) {
    if (typeof val === 'string') {
      assert.doesNotMatch(val, /--link-stdin\s+connect|-LinkStdin\s+['"]?connect/i);
      assert.doesNotMatch(val, /start\.sh|start\.ps1/i);
      assert.doesNotMatch(val, /--allow-node/i);
      assert.doesNotMatch(val, /\bs=/);
      assert.doesNotMatch(val, /--node-key/i);
      assert.doesNotMatch(val, /--sas\s+\S/i);
    }
  }
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock connect-code/);
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman connect/);
  assert.match(CONNECT_PENLOCK_NOTE, /genesis_aum_hash/);
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock approve/);
  assert.match(CONNECT_PENLOCK_NOTE, /~\/hogman lock approve-site/);
  assert.match(CONNECT_PENLOCK_NOTE_WIN, /hogman\.exe lock connect-code/);
  assert.match(CONNECT_PENLOCK_NOTE_WIN, /& "\$env:USERPROFILE\\hogman\.exe" connect/);
  assert.match(CONNECT_PENLOCK_NOTE_WIN, /genesis_aum_hash/);
});
