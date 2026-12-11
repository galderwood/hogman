package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

func IsRoot() bool { return os.Geteuid() == 0 }

// LinuxSystemTool resolves a standard Linux userland utility from fixed system
// directories (including NixOS's system profile) without trusting $PATH.
func LinuxSystemTool(name string) string {
	for _, dir := range []string{"/usr/bin", "/bin", "/run/current-system/sw/bin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func tailscaleCandidates() []string {
	return []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale"}
}

func tailscaleInstallHelp() string {
	return "Install Tailscale (https://tailscale.com/download/linux, or: curl -fsSL https://tailscale.com/install.sh | sh), then run this again."
}

func OpenURL(u string) {
	if !isSafeOpenURL(u) {
		return
	}
	p := LinuxSystemTool("xdg-open")
	if p == "" {
		return
	}
	// Spawn detached so hogman join never hangs waiting for a newly launched
	// browser process to exit.
	cmd := exec.Command(p, u)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// OpenLocalHTMLURL opens a strictly validated local owner-only .html file:// URL
// in the user's default browser without passing secret tokens in argv.
func OpenLocalHTMLURL(raw string) error {
	if _, ok := localHTMLPathFromFileURL(raw); !ok {
		return errors.New("refusing to open invalid local HTML redirect URL")
	}
	p := LinuxSystemTool("xdg-open")
	if p == "" {
		return errors.New("xdg-open not found")
	}
	cmd := exec.Command(p, raw)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
