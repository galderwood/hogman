package platform

import (
	"errors"
	"os"
)

func IsRoot() bool { return os.Geteuid() == 0 }

func tailscaleCandidates() []string {
	// Only check the signed app bundle path.
	return []string{"/Applications/Tailscale.app/Contents/MacOS/Tailscale"}
}

func tailscaleInstallHelp() string {
	return "Install Tailscale from the Mac App Store or https://tailscale.com/download/mac, open it once, then run this again."
}

func OpenURL(u string) {
	if !isSafeOpenURL(u) {
		return
	}
	_, _ = Run("/usr/bin/open", u)
}

// OpenLocalHTMLURL opens a strictly validated local owner-only .html file:// URL
// in the user's default browser without passing secret tokens in argv.
func OpenLocalHTMLURL(raw string) error {
	if _, ok := localHTMLPathFromFileURL(raw); !ok {
		return errors.New("refusing to open invalid local HTML redirect URL")
	}
	_, err := Run("/usr/bin/open", raw)
	return err
}
