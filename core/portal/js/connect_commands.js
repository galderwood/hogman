// Pure command builders for the portal "Connect a machine" flow (`hogman connect`).
// Keeps server setup codes strictly out of command argv (hidden prompt / stdin only),
// never pipes setup codes through start.sh / start.ps1, and enforces Option A
// (Pen Lock-only remote console).

import { isSafeHost } from './share_commands.js';

export const CONNECT_PENLOCK_NOTE =
  'Remote browser console requires Pen Lock enabled on this pen. On Pen Lock-enabled pens, mint a genesis-pinned machine setup code on your laptop with ~/hogman lock connect-code (the web portal cannot supply genesis_aum_hash under Pen Lock), paste it at ~/hogman connect\u2019s hidden prompt, and confirm the server\u2019s SAS fingerprint interactively with ~/hogman lock approve and ~/hogman lock approve-site (never pre-filling --sas). On unlocked pens, run ~/hogman connect --no-console for shares-only or enable Pen Lock first.';

export const CONNECT_PENLOCK_NOTE_WIN =
  'Remote browser console requires Pen Lock enabled on this pen. On Pen Lock-enabled pens, mint a genesis-pinned machine setup code on your laptop with hogman.exe lock connect-code (the web portal cannot supply genesis_aum_hash under Pen Lock), paste it at hogman.exe connect\u2019s hidden prompt, and confirm the server\u2019s SAS fingerprint interactively with hogman.exe lock approve and hogman.exe lock approve-site (never pre-filling --sas). On unlocked pens, run hogman.exe connect --no-console for shares-only or enable Pen Lock first.';

export const CONNECT_INSTALL_NOTE =
  'Don\u2019t have Hogman installed on that machine yet? Install the verified Hogman release binary on that machine first, then run the connect command above and paste the setup code at its hidden prompt.';

export function formatConnectPenLockNote(os = 'unix') {
  return os === 'win' ? CONNECT_PENLOCK_NOTE_WIN : CONNECT_PENLOCK_NOTE;
}

export function buildConnectCommands({ host = '' } = {}) {
  if (host !== '') {
    const h = String(host).trim();
    if (!isSafeHost(h)) {
      throw new Error(`invalid host: ${h}`);
    }
  }
  return {
    ok: true,
    unixCmd: '~/hogman connect',
    winCmd: '& "$env:USERPROFILE\\hogman.exe" connect',
    unixNoConsoleCmd: '~/hogman connect --no-console',
    winNoConsoleCmd: '& "$env:USERPROFILE\\hogman.exe" connect --no-console',
    installNote: CONNECT_INSTALL_NOTE,
  };
}
