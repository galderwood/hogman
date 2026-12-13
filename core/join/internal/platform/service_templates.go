package platform

import (
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"strings"
)

func xmlEscape(s string) (string, error) {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return "", err
	}
	return b.String(), nil
}

func LaunchLabel(zone string) string { return "network.hogman." + zone }

func UnitName(zone string) string { return "hogman-" + zone + ".service" }

func WindowsRunValueName(zone string) string { return "Hogman." + zone }

const (
	// HostdUnitName is the Linux systemd unit name for the multiplexed host daemon.
	HostdUnitName = "hogman-hostd.service"
	// HostdLaunchLabel is the macOS LaunchAgent label for the multiplexed host daemon.
	HostdLaunchLabel = "network.hogman.hostd"
	// HostdWindowsRunValueName is the Windows HKCU Run value name for the multiplexed host daemon.
	HostdWindowsRunValueName = "Hogman.hostd"
)

func winQuoteArg(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty windows command argument")
	}
	if strings.ContainsAny(s, "\r\n\x00\"") {
		return "", errors.New("windows command argument contains disallowed control or quote characters")
	}
	// Per Win32 CommandLineToArgvW rules, backslashes immediately preceding the
	// closing double-quote must be doubled so the closing quote is not escaped.
	trailingBS := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		trailingBS++
	}
	if trailingBS > 0 {
		s += strings.Repeat(`\`, trailingBS)
	}
	return `"` + s + `"`, nil
}

// RenderWindowsRunCommand builds the HKCU\...\Run command line for starting a
// pen agent or host daemon cleanly in the background at user login without
// leaving a console window open.
func RenderWindowsRunCommand(bin, kind, dir string) (string, error) {
	if kind != "agent" && kind != "hostd" {
		return "", fmt.Errorf("invalid Windows autostart target kind %q", kind)
	}
	qBin, err := winQuoteArg(bin)
	if err != nil {
		return "", fmt.Errorf("binary path: %w", err)
	}
	qDir, err := winQuoteArg(dir)
	if err != nil {
		return "", fmt.Errorf("state dir: %w", err)
	}
	return fmt.Sprintf("%s __start-detached %s %s", qBin, kind, qDir), nil
}

// RenderLaunchPlist builds a macOS LaunchAgent plist for a pen agent.
func RenderLaunchPlist(label, bin, dir, logPath string) (string, error) {
	return renderLaunchPlistArgs(label, bin, []string{"agent", dir}, logPath)
}

// RenderHostdLaunchPlist builds a macOS LaunchAgent plist for the multiplexed host daemon.
func RenderHostdLaunchPlist(bin, hostsBase string) (string, error) {
	return renderLaunchPlistArgs(HostdLaunchLabel, bin, []string{"__hostd-run", hostsBase}, path.Join(hostsBase, "hostd.log"))
}

// renderLaunchPlistArgs builds a macOS LaunchAgent plist with XML-escaped strings.
func renderLaunchPlistArgs(label, bin string, args []string, logPath string) (string, error) {
	el, err := xmlEscape(label)
	if err != nil {
		return "", err
	}
	eb, err := xmlEscape(bin)
	if err != nil {
		return "", err
	}
	ep, err := xmlEscape(logPath)
	if err != nil {
		return "", err
	}
	var prog strings.Builder
	prog.WriteString("<string>")
	prog.WriteString(eb)
	prog.WriteString("</string>")
	for _, a := range args {
		ea, err := xmlEscape(a)
		if err != nil {
			return "", err
		}
		prog.WriteString("<string>")
		prog.WriteString(ea)
		prog.WriteString("</string>")
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key><array>%s</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, el, prog.String(), ep, ep), nil
}

func systemdQuote(s string) string {
	// Strip CR/LF so a path cannot inject new unit directives, and escape
	// systemd specifiers (%), environment expansion ($), backslashes, and quotes.
	r := strings.NewReplacer("\r", "", "\n", "", "%", "%%", "$", "$$", `\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

func systemdSingleLine(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

// RenderSystemdUnit builds a systemd user service unit with quoted ExecStart paths.
func RenderSystemdUnit(zone, bin, dir string) string {
	return fmt.Sprintf(`[Unit]
Description=Hogman pen connection (%s)
After=network-online.target

[Service]
ExecStart=%s agent %s
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`, systemdSingleLine(zone), systemdQuote(bin), systemdQuote(dir))
}

// RenderHostdUserSystemdUnit builds a systemd user service unit for running the
// multiplexed host daemon in an unprivileged user session with UMask=0077 and
// NoNewPrivileges=yes.
func RenderHostdUserSystemdUnit(binPath, hostsBase string) string {
	return fmt.Sprintf(`[Unit]
Description=Hogman multiplexed host daemon
After=network-online.target

[Service]
UMask=0077
NoNewPrivileges=yes
ExecStart=%s __hostd-run %s
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`, systemdQuote(binPath), systemdQuote(hostsBase))
}
