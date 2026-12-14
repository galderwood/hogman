package releasesig

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// ManifestVersionHeader is the signed SHA256SUMS header binding the manifest
	// to its canonical release version string (without a leading "v").
	ManifestVersionHeader = "# hogman-release-version: "
	// ManifestSerialHeader is the signed SHA256SUMS header carrying a strictly
	// monotonically increasing positive release serial for anti-rollback.
	ManifestSerialHeader = "# hogman-release-serial: "

	manifestHeaderPrefix = "# hogman-release-"
)

var (
	manifestVersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,127}$`)
	manifestSerialRE  = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// ManifestMetadata holds the signed anti-rollback metadata embedded at the top
// of a client release SHA256SUMS manifest.
type ManifestMetadata struct {
	Version string
	Serial  uint64
}

// ValidateManifestVersion checks that raw is a canonical release version string
// suitable for signing inside SHA256SUMS (no leading "v", no whitespace or "..").
func ValidateManifestVersion(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("release version is empty")
	}
	if strings.HasPrefix(raw, "v") || strings.HasPrefix(raw, "V") {
		return "", fmt.Errorf("release version %q must not include a leading 'v'", raw)
	}
	if strings.Contains(raw, "..") || !manifestVersionRE.MatchString(raw) {
		return "", fmt.Errorf("invalid release version %q", raw)
	}
	return raw, nil
}

// ParseManifestMetadata strictly extracts and validates the required signed
// `# hogman-release-version:` and `# hogman-release-serial:` header lines from
// a verified SHA256SUMS manifest. Missing, duplicate, or malformed headers fail
// closed.
func ParseManifestMetadata(data []byte) (ManifestMetadata, error) {
	if len(data) == 0 {
		return ManifestMetadata{}, errors.New("empty release manifest")
	}
	var (
		meta       ManifestMetadata
		sawVersion bool
		sawSerial  bool
	)
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if !strings.HasPrefix(line, manifestHeaderPrefix) {
			continue
		}
		switch {
		case strings.HasPrefix(line, ManifestVersionHeader):
			if sawVersion {
				return ManifestMetadata{}, errors.New("duplicate signed release version header in manifest")
			}
			v, err := ValidateManifestVersion(strings.TrimPrefix(line, ManifestVersionHeader))
			if err != nil {
				return ManifestMetadata{}, fmt.Errorf("invalid signed release version header: %w", err)
			}
			meta.Version = v
			sawVersion = true
		case strings.HasPrefix(line, ManifestSerialHeader):
			if sawSerial {
				return ManifestMetadata{}, errors.New("duplicate signed release serial header in manifest")
			}
			rawSer := strings.TrimPrefix(line, ManifestSerialHeader)
			if !manifestSerialRE.MatchString(rawSer) {
				return ManifestMetadata{}, fmt.Errorf("invalid signed release serial %q (must be a positive base-10 integer)", rawSer)
			}
			s, err := strconv.ParseUint(rawSer, 10, 64)
			if err != nil || s == 0 {
				return ManifestMetadata{}, fmt.Errorf("invalid signed release serial %q", rawSer)
			}
			meta.Serial = s
			sawSerial = true
		default:
			return ManifestMetadata{}, fmt.Errorf("malformed or unrecognized release metadata header %q", line)
		}
	}
	if !sawVersion {
		return ManifestMetadata{}, errors.New("release manifest missing required signed header '# hogman-release-version:'")
	}
	if !sawSerial {
		return ManifestMetadata{}, errors.New("release manifest missing required signed header '# hogman-release-serial:'")
	}
	return meta, nil
}

// StampManifestMetadata prepends the canonical `# hogman-release-version:` and
// `# hogman-release-serial:` headers to raw SHA256SUMS content. It fails closed
// if raw is empty, version/serial is invalid, or release metadata headers are
// already present.
func StampManifestMetadata(raw []byte, version string, serial uint64) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("refusing to stamp empty manifest")
	}
	v, err := ValidateManifestVersion(version)
	if err != nil {
		return nil, err
	}
	if serial == 0 {
		return nil, errors.New("release serial must be a positive integer")
	}
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.HasPrefix(line, manifestHeaderPrefix) {
			return nil, errors.New("manifest already contains release metadata headers")
		}
	}
	var b strings.Builder
	b.Grow(len(ManifestVersionHeader) + len(v) + len(ManifestSerialHeader) + 24 + len(raw))
	b.WriteString(ManifestVersionHeader)
	b.WriteString(v)
	b.WriteByte('\n')
	b.WriteString(ManifestSerialHeader)
	b.WriteString(strconv.FormatUint(serial, 10))
	b.WriteByte('\n')
	b.Write(raw)
	return []byte(b.String()), nil
}
