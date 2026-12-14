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
	_ = OpenWebURL(u)
}

// OpenWebURL opens a strictly validated http:// or https:// URL in the user's
// default browser and returns any launch error.
func OpenWebURL(raw string) error {
	if !isSafeOpenURL(raw) {
		return errors.New("refusing to open invalid web URL")
	}
	_, err := Run("/usr/bin/open", raw)
	return err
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
