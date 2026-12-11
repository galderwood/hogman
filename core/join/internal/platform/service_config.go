package platform

import (
	"encoding/xml"
	"io"
	"path"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

// ParseLaunchPlistArgs extracts all <string> entries from ProgramArguments in a
// macOS LaunchAgent plist XML document.
func ParseLaunchPlistArgs(plistXML string) []string {
	dec := xml.NewDecoder(strings.NewReader(plistXML))
	inKey := false
	lastKey := ""
	inProgArgs := false
	var args []string
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return args
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				inKey = true
			case "array":
				if lastKey == "ProgramArguments" {
					inProgArgs = true
				}
			case "string":
				if inProgArgs {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						args = append(args, strings.TrimSpace(val))
					}
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				inKey = false
			case "array":
				if inProgArgs {
					return args
				}
			}
		case xml.CharData:
			if inKey {
				lastKey = strings.TrimSpace(string(t))
			}
		}
	}
}

// ParseLaunchPlistProgram extracts the executable path (ProgramArguments[0] or
// Program) from a macOS LaunchAgent plist XML document.
func ParseLaunchPlistProgram(plistXML string) string {
	if args := ParseLaunchPlistArgs(plistXML); len(args) > 0 && args[0] != "" {
		return args[0]
	}
	dec := xml.NewDecoder(strings.NewReader(plistXML))
	inKey := false
	lastKey := ""
	inProg := false
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				inKey = true
			case "string":
				if inProg {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						return strings.TrimSpace(val)
					}
					return ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "key" {
				inKey = false
			}
		case xml.CharData:
			if inKey {
				lastKey = strings.TrimSpace(string(t))
				inProg = lastKey == "Program"
			}
		}
	}
}

func serviceDirFromArgs(args []string) string {
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "agent" || args[i] == "__share-run" || args[i] == "__hostd-run" {
			d := strings.TrimSpace(args[i+1])
			if d != "" {
				return path.Clean(d)
			}
		}
	}
	return ""
}

// ParseLaunchPlistAgentDir extracts the state directory passed to `agent <dir>`
// or `__share-run <dir>` from a macOS LaunchAgent plist XML document.
func ParseLaunchPlistAgentDir(plistXML string) string {
	return serviceDirFromArgs(ParseLaunchPlistArgs(plistXML))
}

// ParseLaunchctlPrintArgs extracts the argument lines inside `arguments = { ... }`
// from `launchctl print gui/<uid>/<label>` output.
func ParseLaunchctlPrintArgs(out string) []string {
	inArgs := false
	var args []string
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if !inArgs {
			if line == "arguments = {" {
				inArgs = true
			}
			continue
		}
		if line == "}" {
			break
		}
		if line != "" {
			args = append(args, line)
		}
	}
	return args
}

// ParseLaunchctlPrintPath extracts the `path = <plist>` field from `launchctl print`.
func ParseLaunchctlPrintPath(out string) string {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "path = ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "path = "))
		}
	}
	return ""
}

// ParseLaunchctlPrintAgentDir extracts the `agent <dir>` / `__share-run <dir>`
// state directory from `launchctl print` output.
func ParseLaunchctlPrintAgentDir(out string) string {
	return serviceDirFromArgs(ParseLaunchctlPrintArgs(out))
}

// ParseSystemdUnitExecArgs splits the first ExecStart= line in a systemd unit
// file into arguments, handling optional command prefixes and double-quoting.
func ParseSystemdUnitExecArgs(unitContent string) []string {
	for _, rawLine := range strings.Split(unitContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		if val == "" {
			continue
		}
		val = strings.TrimSpace(strings.TrimLeft(val, "-@+!:"))
		if val == "" {
			continue
		}
		var args []string
		for i := 0; i < len(val); {
			for i < len(val) && (val[i] == ' ' || val[i] == '\t') {
				i++
			}
			if i >= len(val) {
				break
			}
			var b strings.Builder
			if val[i] == '"' {
				i++
				escaped := false
				for i < len(val) {
					ch := val[i]
					i++
					if escaped {
						b.WriteByte(ch)
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
					if ch == '"' {
						break
					}
					b.WriteByte(ch)
				}
			} else {
				for i < len(val) && val[i] != ' ' && val[i] != '\t' {
					b.WriteByte(val[i])
					i++
				}
			}
			if tok := strings.TrimSpace(b.String()); tok != "" {
				args = append(args, tok)
			}
		}
		if len(args) > 0 {
			return args
		}
	}
	return nil
}

// ParseSystemdUnitExecBinary extracts the executable path from ExecStart= in a
// systemd unit file (handling optional systemd command prefixes and quoting).
func ParseSystemdUnitExecBinary(unitContent string) string {
	if args := ParseSystemdUnitExecArgs(unitContent); len(args) > 0 {
		return args[0]
	}
	return ""
}

// ParseSystemdUnitAgentDir extracts the `agent <dir>` / `__share-run <dir>`
// state directory from a systemd unit file.
func ParseSystemdUnitAgentDir(unitContent string) string {
	return serviceDirFromArgs(ParseSystemdUnitExecArgs(unitContent))
}

// ParseSystemctlShowAgentDir extracts the `agent <dir>` / `__share-run <dir>`
// state directory from `systemctl --user show -p ExecStart --value <unit>`.
func ParseSystemctlShowAgentDir(out string) string {
	idx := strings.Index(out, "argv[]=")
	if idx < 0 {
		return ""
	}
	rest := out[idx+len("argv[]="):]
	if semi := strings.Index(rest, " ;"); semi >= 0 {
		rest = rest[:semi]
	} else if end := strings.Index(rest, "}"); end >= 0 {
		rest = rest[:end]
	}
	rest = strings.TrimSpace(rest)
	for _, verb := range []string{" agent ", " __share-run ", " __hostd-run "} {
		if vi := strings.Index(rest, verb); vi >= 0 {
			d := strings.TrimSpace(rest[vi+len(verb):])
			if d != "" {
				return path.Clean(d)
			}
		}
	}
	return ""
}

// ParseWindowsRunBinary extracts the executable path from a Windows HKCU Run
// command line such as `"C:\Users\...\hogman.exe" agent "..."`.
func ParseWindowsRunBinary(cmdLine string) string {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "\"") {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
		return strings.TrimSpace(s[1:])
	}
	if sp := strings.IndexAny(s, " \t"); sp >= 0 {
		return strings.TrimSpace(s[:sp])
	}
	return s
}

// ParseWindowsRunArgs splits a Windows HKCU Run command line into argv tokens
// following Win32 CommandLineToArgvW double-quote and backslash rules.
func ParseWindowsRunArgs(cmdLine string) []string {
	var args []string
	i := 0
	n := len(cmdLine)
	for i < n {
		for i < n && (cmdLine[i] == ' ' || cmdLine[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		var b strings.Builder
		inQuotes := false
		for i < n {
			ch := cmdLine[i]
			if !inQuotes && (ch == ' ' || ch == '\t') {
				break
			}
			if ch == '\\' {
				bs := 0
				for i < n && cmdLine[i] == '\\' {
					bs++
					i++
				}
				if i < n && cmdLine[i] == '"' {
					b.WriteString(strings.Repeat(`\`, bs/2))
					if bs%2 == 1 {
						b.WriteByte('"')
						i++
					} else {
						inQuotes = !inQuotes
						i++
					}
					continue
				}
				b.WriteString(strings.Repeat(`\`, bs))
				continue
			}
			if ch == '"' {
				inQuotes = !inQuotes
				i++
				continue
			}
			b.WriteByte(ch)
			i++
		}
		if tok := strings.TrimSpace(b.String()); tok != "" {
			args = append(args, tok)
		}
	}
	return args
}

// ParseWindowsRunAgentDir extracts the state directory from a Windows HKCU Run
// command line (`"...hogman.exe" __start-detached agent "<dir>"`,
// `"...hogman.exe" __start-detached share "<dir>"`, or legacy `agent`/`__share-run`).
func ParseWindowsRunAgentDir(cmdLine string) string {
	args := ParseWindowsRunArgs(cmdLine)
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "agent" || args[i] == "share" || args[i] == "__share-run" || args[i] == "hostd" || args[i] == "__hostd-run" {
			return strings.TrimSpace(args[i+1])
		}
	}
	return ""
}

// IsKnownLegacyHogmanBinary reports whether binPath's filename matches a known
// Hogman client binary name (hogman, hogman.exe, hogman-join, hogman-join.exe).
func IsKnownLegacyHogmanBinary(binPath string) bool {
	p := strings.TrimSpace(binPath)
	if p == "" {
		return false
	}
	base := p
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	return isHogmanBinaryBase(base)
}

// AgentServiceNeedsCanonical reports whether zone has an installed login service
// whose configured executable differs from canonicalBin.
func AgentServiceNeedsCanonical(zone, canonicalBin string) bool {
	if zone == "" || canonicalBin == "" {
		return false
	}
	cur := ConfiguredAgentBinary(zone)
	if cur == "" {
		return false
	}
	return !fsutil.SameFilePath(cur, canonicalBin)
}
