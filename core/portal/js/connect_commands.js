// Pure command builders for the portal "Connect a machine" flow (`hogman connect`).
// Keeps server setup codes strictly out of command argv (hidden prompt / stdin only),
// never pipes setup codes through start.sh / start.ps1, leads portal-minted unlocked
// `s=` codes with `--no-console` so they succeed on the first try, and points Pen Lock
// remote console users to `hogman lock connect-code` -> `hogman connect` (Option A).

import { isSafeHost } from './share_commands.js';

export const CONNECT_PENLOCK_NOTE =
  'Want remote browser console? On a Pen Lock-enabled pen, run ~/hogman lock connect-code on your laptop to mint a genesis-pinned code (the web portal cannot supply genesis_aum_hash under Pen Lock), then run ~/hogman connect on the machine and paste it at the hidden prompt. Confirm the server\u2019s SAS fingerprint interactively with ~/hogman lock approve and ~/hogman lock approve-site (never pre-filling --sas).';

export const CONNECT_PENLOCK_NOTE_WIN =
  'Want remote browser console? On a Pen Lock-enabled pen, run hogman.exe lock connect-code on your laptop to mint a genesis-pinned code (the web portal cannot supply genesis_aum_hash under Pen Lock), then run & "$env:USERPROFILE\\hogman.exe" connect on the machine and paste it at the hidden prompt. Confirm the server\u2019s SAS fingerprint interactively with hogman.exe lock approve and hogman.exe lock approve-site (never pre-filling --sas).';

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
    unixPortalCmd: '~/hogman connect --no-console',
    winPortalCmd: '& "$env:USERPROFILE\\hogman.exe" connect --no-console',
    unixCmd: '~/hogman connect',
    winCmd: '& "$env:USERPROFILE\\hogman.exe" connect',
    unixNoConsoleCmd: '~/hogman connect --no-console',
    winNoConsoleCmd: '& "$env:USERPROFILE\\hogman.exe" connect --no-console',
    installNote: CONNECT_INSTALL_NOTE,
  };
}
