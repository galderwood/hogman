package main

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func positiveIntEnv(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		log.Fatalf("%s must be a positive integer (got %q)", k, v)
	}
	return n
}

func durEnv(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			log.Fatalf("%s: %v", k, err)
		}
		return d
	}
	return def
}

func propTimeoutEnv(k string) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return 0
	}
	if v == "-1" {
		return -1
	}
	return durEnv(k, 0)
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// requireTsnetStateDir enforces that serve runs with an embedded tsnet state
// directory (fail closed when unset).
func requireTsnetStateDir(tsnetStateDir string) (string, error) {
	tsnetStateDir = strings.TrimSpace(tsnetStateDir)
	if tsnetStateDir == "" {
		return "", errors.New("TSNET_STATE_DIR is required")
	}
	return tsnetStateDir, nil
}

func loadHomeCertConfig(s *registrar.Service, homeTLSDir string, logger *slog.Logger) acme.HomeConfig {
	return acme.HomeConfig{
		Zone:               s.Zone(),
		HomeTLSDir:         homeTLSDir,
		StorageDir:         env("ACME_STORAGE_DIR", "/var/lib/registrar/acme"),
		PrimaryCA:          strings.TrimSpace(os.Getenv("ACME_CA_URL")),
		FallbackCA:         strings.TrimSpace(os.Getenv("ACME_FALLBACK_CA_URL")),
		Email:              strings.TrimSpace(os.Getenv("ACME_EMAIL")),
		CARootFile:         strings.TrimSpace(os.Getenv("ACME_CA_ROOT")),
		Resolvers:          parseCSV(os.Getenv("ACME_RESOLVERS")),
		PropagationDelay:   durEnv("ACME_PROPAGATION_DELAY", 0),
		PropagationTimeout: propTimeoutEnv("ACME_PROPAGATION_TIMEOUT"),
		Backend:            s.ACMEBackend(),
		IsRenewOnly:        s.IsRenewOnly,
		Logger:             logger,
	}
}

type setupMode int

const (
	setupModeServe setupMode = iota
	setupModeCLIMutate
	setupModeCLIReadOnly
)

func setup() (*registrar.Service, func() error) {
	return setupWithMode(setupModeServe)
}

func setupWithMode(mode setupMode) (*registrar.Service, func() error) {
	svc, closeStore, err := setupWithModeE(mode)
	if err != nil {
		log.Fatal(err)
	}
	return svc, closeStore
}

func resolveCodeHMACKeyConfig(dbPath, keyFileEnv string, mode setupMode) (path string, readOnly bool, allowMissing bool, err error) {
	keyPath := strings.TrimSpace(keyFileEnv)
	if keyPath != "" {
		return keyPath, true, false, nil
	}
	sibling := filepath.Join(filepath.Dir(dbPath), "code_hmac.key")
	switch mode {
	case setupModeServe:
		// Only `registrar serve` (Docker Compose / standalone without host-injected
		// CODE_HMAC_KEY_FILE) may auto-create a sibling code_hmac.key.
		return sibling, false, false, nil
	case setupModeCLIReadOnly:
		if _, statErr := os.Stat(sibling); statErr == nil {
			return sibling, true, false, nil
		}
		return "", false, true, nil
	case setupModeCLIMutate:
		// Mutating CLI subcommands must NEVER auto-create code_hmac.key:
		// if a native host wrapper omits CODE_HMAC_KEY_FILE, fail closed rather
		// than silently minting a stray key under data/registrar/.
		if _, statErr := os.Stat(sibling); statErr != nil {
			if os.IsNotExist(statErr) {
				return "", true, false, fmt.Errorf("code_hmac.key not found at %s (set CODE_HMAC_KEY_FILE or run registrar serve first; CLI commands never create an HMAC key)", sibling)
			}
			return "", true, false, fmt.Errorf("stat %s: %w", sibling, statErr)
		}
		return sibling, true, false, nil
	default:
		return "", true, false, fmt.Errorf("unknown setup mode %d", mode)
	}
}

func setupWithModeE(mode setupMode) (*registrar.Service, func() error, error) {
	readOnly := mode == setupModeCLIReadOnly
	coreIP := strings.TrimSpace(os.Getenv("CORE_MESH_IP"))
	if coreIP == "" {
		if tsDir := strings.TrimSpace(os.Getenv("TSNET_STATE_DIR")); tsDir != "" {
			if raw, err := os.ReadFile(filepath.Join(tsDir, "mesh-ip")); err == nil {
				coreIP = strings.TrimSpace(string(raw))
			}
		}
	}
	var acmeBackend acme.Backend
	if chURL := strings.TrimSpace(os.Getenv("CHALLENGE_DNS_URL")); chURL != "" {
		tokPath := env("CHALLENGE_DNS_TOKEN_FILE", "/secrets/challenge_dns_token")
		tokBytes, err := os.ReadFile(tokPath)
		if err != nil {
			return nil, nil, fmt.Errorf("challenge DNS token %s: %w", tokPath, err)
		}
		cli, err := acme.NewChallengeDNSClient(chURL, string(tokBytes))
		if err != nil {
			return nil, nil, fmt.Errorf("challenge DNS client: %w", err)
		}
		acmeBackend = cli
	}
	zone := os.Getenv("ZONE")
	if zone == "" {
		return nil, nil, errors.New("ZONE is not set")
	}
	publicHost := os.Getenv("PUBLIC_HOST")
	if publicHost == "" {
		return nil, nil, errors.New("PUBLIC_HOST is not set")
	}
	dbPath := env("DB", "/var/lib/registrar/registrar.db")
	codeHMACKeyPath, codeHMACKeyReadOnly, allowMissingCodeHMACKey, err := resolveCodeHMACKeyConfig(dbPath, env("CODE_HMAC_KEY_FILE", ""), mode)
	if err != nil {
		return nil, nil, err
	}
	cfg := registrar.Config{
		Zone:                    zone,
		PublicHost:              publicHost,
		CoreIP:                  coreIP,
		Theme:                   env("THEME", ""),
		InviteTTL:               durEnv("INVITE_TTL", 7*24*time.Hour),
		DeviceKeyTTL:            durEnv("DEVICE_KEY_TTL", registrar.DefaultDeviceKeyTTL),
		MembersCanInvite:        env("MEMBERS_CAN_INVITE", "false") == "true",
		MaxMembers:              positiveIntEnv("MAX_MEMBERS", registrar.DefaultMaxMembers),
		MaxDevices:              positiveIntEnv("MAX_DEVICES", registrar.DefaultMaxDevices),
		BillingStatusPath:       env("BILLING_STATUS_FILE", filepath.Join(filepath.Dir(dbPath), "billing-status.json")),
		RenewKeyPath:            strings.TrimSpace(env("RENEW_KEY_FILE", "")),
		CodeHMACKeyPath:         codeHMACKeyPath,
		CodeHMACKeyReadOnly:     codeHMACKeyReadOnly,
		AllowMissingCodeHMACKey: allowMissingCodeHMACKey,
		ACMEBackend:             acmeBackend,
		Logger:                  slog.Default(),
	}
	key, err := os.ReadFile(env("HEADSCALE_API_KEY_FILE", "/secrets/headscale_api_key"))
	if err != nil {
		return nil, nil, fmt.Errorf("headscale API key: %w", err)
	}
	var st *store.Store
	if readOnly {
		st, err = store.OpenReadOnly(dbPath)
	} else {
		st, err = store.Open(dbPath)
	}
	if err != nil {
		return nil, nil, err
	}
	st.SetLogger(slog.Default())
	hs := headscale.New(env("HEADSCALE_URL", "http://headscale:8080"), strings.TrimSpace(string(key)))
	svc, err := registrar.NewService(cfg, st, hs)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	return svc, st.Close, nil
}
