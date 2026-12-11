// Command gen-build-tags generates and verifies the checked-in ts_omit_*
// Go build-tag files from core/{build-tags-allowlist,registrar-build-tags-allowlist,mobile-build-tags-allowlist}.txt
// using tailscale.com/feature/featuretags.
//
// Usage (run from core or core/join):
//
//	go run ./join/cmd/gen-build-tags           # write core/{join,registrar,join/mobile}/build-tags.txt
//	go run ./join/cmd/gen-build-tags --check   # verify files match allowlists (CI drift check)
//	go run ./join/cmd/gen-build-tags --list    # print kept and omitted Tailscale features
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"tailscale.com/feature/featuretags"

	"github.com/galderwood/hogman/core/internal/atomicfile"
)

// forbiddenAllowlist features must never be enabled in Hogman binaries.
var forbiddenAllowlist = []featuretags.FeatureTag{
	"peerapiserver", // wildcard host TCP listener & packet-filter bypass
	"logtail",       // #215: telemetry/log uploads to log.tailscale.com
	"ssh",
	"webclient",
	"drive",
	"taildrop",
	"c2n",
	"remoteconfig",
}

// requiredAllowlist features are required for Hogman's desktop client (core/join)
// security or core tsnet operation and must always remain present.
var requiredAllowlist = []featuretags.FeatureTag{
	"acme",
	"bakedroots",
	"ipnbus",
	"nattraversal",
	"netstack",
	"serve",
	"tailnetlock",
	"udptransport",
}

// registrarRequiredAllowlist features are required for core/registrar.
var registrarRequiredAllowlist = []featuretags.FeatureTag{
	"acme",
	"bakedroots",
	"ipnbus",
	"nattraversal",
	"netstack",
	"serve",
	"udptransport",
}

// registrarExtraForbidden features must never be enabled in core/registrar
// (the registrar is a server binary that never runs TKA).
var registrarExtraForbidden = []featuretags.FeatureTag{
	"tailnetlock",
}

// mobileRequiredAllowlist features are required for Hogman Mobile's kernel-TUN
// engine (core/join/mobile/cabi), which intentionally omits netstack/acme/serve.
var mobileRequiredAllowlist = []featuretags.FeatureTag{
	"bakedroots",
	"ipnbus",
	"nattraversal",
	"tailnetlock",
	"udptransport",
}

func defaultCoreDir() string {
	if _, err := os.Stat("build-tags-allowlist.txt"); err == nil {
		return "."
	}
	return ".."
}

func main() {
	coreDir := defaultCoreDir()
	checkOnly := flag.Bool("check", false, "verify checked-in build-tags.txt files match allowlist without modifying them")
	listOnly := flag.Bool("list", false, "print kept and omitted features and exit")
	allowlistPath := flag.String("allowlist", filepath.Join(coreDir, "build-tags-allowlist.txt"), "path to desktop client feature allowlist file")
	targetsCSV := flag.String("targets", filepath.Join(coreDir, "join", "build-tags.txt"), "comma-separated desktop client build-tags.txt target paths")
	registrarAllowlistPath := flag.String("registrar-allowlist", filepath.Join(coreDir, "registrar-build-tags-allowlist.txt"), "path to registrar feature allowlist file (empty to skip)")
	registrarTargetsCSV := flag.String("registrar-targets", filepath.Join(coreDir, "registrar", "build-tags.txt"), "comma-separated registrar build-tags.txt target paths")
	mobileAllowlistPath := flag.String("mobile-allowlist", filepath.Join(coreDir, "mobile-build-tags-allowlist.txt"), "path to mobile feature allowlist file (empty to skip)")
	mobileTargetsCSV := flag.String("mobile-targets", filepath.Join(coreDir, "join", "mobile", "build-tags.txt"), "comma-separated mobile build-tags.txt target paths")
	flag.Parse()

	if err := run(*allowlistPath, splitNonEmpty(*targetsCSV), *checkOnly, *listOnly, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "gen-build-tags: %v\n", err)
		os.Exit(1)
	}
	if strings.TrimSpace(*registrarAllowlistPath) != "" {
		if err := runWithRules(*registrarAllowlistPath, splitNonEmpty(*registrarTargetsCSV), registrarRequiredAllowlist, registrarExtraForbidden, *checkOnly, *listOnly, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "gen-build-tags (registrar): %v\n", err)
			os.Exit(1)
		}
	}
	if strings.TrimSpace(*mobileAllowlistPath) != "" {
		if err := runWithRules(*mobileAllowlistPath, splitNonEmpty(*mobileTargetsCSV), mobileRequiredAllowlist, nil, *checkOnly, *listOnly, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "gen-build-tags (mobile): %v\n", err)
			os.Exit(1)
		}
	}
}

func splitNonEmpty(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseAllowlist(r io.Reader) ([]featuretags.FeatureTag, error) {
	var keep []featuretags.FeatureTag
	seen := make(map[featuretags.FeatureTag]bool)
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.ContainsAny(line, " \t,") {
			return nil, fmt.Errorf("line %d: expected single feature name, got %q", lineNo, line)
		}
		ft := featuretags.FeatureTag(line)
		if seen[ft] {
			return nil, fmt.Errorf("line %d: duplicate feature %q", lineNo, ft)
		}
		seen[ft] = true
		keep = append(keep, ft)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keep) == 0 {
		return nil, errors.New("allowlist is empty")
	}
	return keep, nil
}

func validateAndGenerate(keep []featuretags.FeatureTag) ([]string, error) {
	return validateAndGenerateWithRules(keep, requiredAllowlist, nil)
}

func validateAndGenerateWithRules(keep, required, extraForbidden []featuretags.FeatureTag) ([]string, error) {
	keptSet := make(map[featuretags.FeatureTag]bool, len(keep))
	for _, ft := range keep {
		if _, ok := featuretags.Features[ft]; !ok {
			return nil, fmt.Errorf("unknown Tailscale feature %q in allowlist", ft)
		}
		if !ft.IsOmittable() {
			return nil, fmt.Errorf("feature %q is opt-in (not omittable) and must not appear in allowlist", ft)
		}
		keptSet[ft] = true
	}

	// Enforce explicit transitive dependencies so nothing sneaks in implicitly.
	for _, ft := range keep {
		for dep := range featuretags.Requires(ft) {
			if !keptSet[dep] {
				return nil, fmt.Errorf("feature %q requires %q, which must be listed explicitly in the allowlist", ft, dep)
			}
		}
	}

	for _, f := range forbiddenAllowlist {
		if keptSet[f] {
			return nil, fmt.Errorf("forbidden feature %q must not be in allowlist", f)
		}
	}
	for _, f := range extraForbidden {
		if keptSet[f] {
			return nil, fmt.Errorf("forbidden feature %q must not be in allowlist", f)
		}
	}
	for _, req := range required {
		if !keptSet[req] {
			return nil, fmt.Errorf("required feature %q is missing from allowlist", req)
		}
	}

	tags := featuretags.MinTags(keep...)
	if !slices.Contains(tags, "ts_omit_peerapiserver") {
		return nil, errors.New("generated tag list missing required ts_omit_peerapiserver")
	}
	if !slices.Contains(tags, "ts_omit_logtail") {
		return nil, errors.New("generated tag list missing required ts_omit_logtail")
	}
	for _, f := range extraForbidden {
		omitTag := f.OmitTag()
		if !slices.Contains(tags, omitTag) {
			return nil, fmt.Errorf("generated tag list missing required %s for forbidden feature %q", omitTag, f)
		}
	}
	for _, req := range required {
		omitTag := req.OmitTag()
		if slices.Contains(tags, omitTag) {
			return nil, fmt.Errorf("generated tag list unexpectedly omits required feature %q (%s)", req, omitTag)
		}
	}
	return tags, nil
}

func run(allowlistPath string, targets []string, checkOnly, listOnly bool, stdout io.Writer) error {
	return runWithRules(allowlistPath, targets, requiredAllowlist, nil, checkOnly, listOnly, stdout)
}

func runWithRules(allowlistPath string, targets []string, required, extraForbidden []featuretags.FeatureTag, checkOnly, listOnly bool, stdout io.Writer) error {
	f, err := os.Open(allowlistPath)
	if err != nil {
		return fmt.Errorf("open allowlist %s: %w", allowlistPath, err)
	}
	defer f.Close()

	keep, err := parseAllowlist(f)
	if err != nil {
		return fmt.Errorf("parse %s: %w", allowlistPath, err)
	}
	tags, err := validateAndGenerateWithRules(keep, required, extraForbidden)
	if err != nil {
		return err
	}

	if listOnly {
		keptSorted := slices.Clone(keep)
		slices.Sort(keptSorted)
		fmt.Fprintf(stdout, "Kept (%d):\n", len(keptSorted))
		for _, ft := range keptSorted {
			fmt.Fprintf(stdout, "  %s — %s\n", ft, featuretags.Features[ft].Desc)
		}
		fmt.Fprintf(stdout, "\nOmitted (%d):\n", len(tags))
		for _, tag := range tags {
			ft := featuretags.FeatureTag(strings.TrimPrefix(tag, "ts_omit_"))
			fmt.Fprintf(stdout, "  %s — %s\n", tag, featuretags.Features[ft].Desc)
		}
		return nil
	}

	if len(targets) == 0 {
		return errors.New("no target paths specified")
	}
	want := []byte(strings.Join(tags, ",") + "\n")

	if checkOnly {
		for _, dst := range targets {
			got, err := os.ReadFile(dst)
			if err != nil {
				return fmt.Errorf("read %s: %w (run: cd core && go run ./join/cmd/gen-build-tags)", dst, err)
			}
			gotNorm := bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n"))
			if !bytes.Equal(gotNorm, want) {
				return fmt.Errorf("%s is out of date with %s (got %d bytes, want %d bytes; run: cd core && go run ./join/cmd/gen-build-tags)", dst, allowlistPath, len(gotNorm), len(want))
			}
		}
		fmt.Fprintf(stdout, "OK: %d target(s) match %s (%d kept, %d omitted)\n", len(targets), allowlistPath, len(keep), len(tags))
		return nil
	}

	for _, dst := range targets {
		if err := atomicfile.WriteFile(dst, want, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
	}
	fmt.Fprintf(stdout, "Wrote %d target(s) from %s (%d kept, %d omitted)\n", len(targets), allowlistPath, len(keep), len(tags))
	return nil
}
