package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

const usage = `registrar: members, invites, devices and names for one Hogman network

  serve                                  run the server
  health                                 check mesh socket and home TLS readiness
  derp-map                               print the embedded mesh DERP map as JSON
  gate-cert [health]                     maintain (or check) the host front-door wildcard certificate

  member add <handle> [--role owner|admin|member]
  member list
  member suspend <handle> [reason...]    cut off all their devices; reversible
  member resume <handle>
  member kick <handle> [reason...]       end the membership, delete devices, and retire names
  member role <handle> <role>

  invite create [--role member|admin] [--ttl 168h] [--note text]
  invite list
  invite revoke <id>

  device key <handle> personal|server [--ttl 168h] [--replace-open]
                                         one-time key to join a device (personal: a member's
                                         first device only; there is no account recovery)
  device keys [--json]                   list open (unused, unrevoked, unexpired) device keys
  device cancel <id>                     revoke an open, unused device key
  device list
  device rm <id>

  name list
  name claim <handle> <name> <device-id> [--note text]
  name release <name>

  audit [count]
  sync [--accept-drift]                  reconcile with headscale now (--accept-drift interactively
                                         overrides a tripped mass-retirement circuit breaker)
`

func cliBad(f string, a ...any) error {
	return &registrar.Error{Kind: registrar.KindInvalid, Msg: fmt.Sprintf(f, a...)}
}

var boolFlags = map[string]bool{
	"replace-open": true,
	"json":         true,
	"accept-drift": true,
}

var valueFlags = map[string]bool{
	"role": true,
	"ttl":  true,
	"note": true,
}

// splitFlags pulls known "--name value", "--name=value", and boolean flags out
// of args, wherever they appear. Unknown "--..." flags and value flags missing
// their value fail closed with a usage error.
func splitFlags(args []string) (pos []string, flags map[string]string, err error) {
	flags = map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			raw := strings.TrimPrefix(arg, "--")
			name, val, hasEq := strings.Cut(raw, "=")
			switch {
			case boolFlags[name]:
				if hasEq {
					flags[name] = val
				} else {
					flags[name] = "true"
				}
			case valueFlags[name]:
				if hasEq {
					flags[name] = val
				} else if i+1 < len(args) {
					flags[name] = args[i+1]
					i++
				} else {
					return nil, nil, cliBad("flag --%s requires a value", name)
				}
			default:
				return nil, nil, cliBad("unknown flag --%s", name)
			}
			continue
		}
		pos = append(pos, arg)
	}
	return pos, flags, nil
}

func need(pos []string, n int, use string) error {
	if len(pos) < n {
		return cliBad("usage: registrar %s", use)
	}
	return nil
}

func checkExactArgs(pos []string, n int, use string) error {
	if len(pos) < n {
		return cliBad("usage: registrar %s", use)
	}
	if len(pos) > n {
		return cliBad("unexpected argument %q (usage: registrar %s)", pos[n], use)
	}
	return nil
}

func checkAllowedFlags(flags map[string]string, allowed ...string) error {
	if len(flags) == 0 {
		return nil
	}
	ok := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		ok[k] = true
	}
	keys := make([]string, 0, len(flags))
	for k := range flags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !ok[k] {
			return cliBad("unknown flag --%s", k)
		}
	}
	return nil
}

func parseBoolFlag(flags map[string]string, name string) (bool, error) {
	v, ok := flags[name]
	if !ok {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, cliBad("--%s: %v", name, err)
	}
	return b, nil
}

func table(rows [][]string) {
	tableTo(os.Stdout, rows)
}

func ts(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04") }

func parsePositiveID(raw, kind string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, cliBad("invalid %s id %q", kind, raw)
	}
	return id, nil
}

// isReadOnlyCLI reports whether args names a strictly read-only CLI command
// that can open the SQLite ledger via store.OpenReadOnly without taking a write
// lock or running migrations.
func isReadOnlyCLI(args []string) bool {
	pos, _, err := splitFlags(args)
	if err != nil || len(pos) < 1 {
		return false
	}
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
	}
	switch pos[0] {
	case "member", "invite", "name":
		return sub == "list"
	case "device":
		return sub == "list" || sub == "keys"
	case "audit":
		return true
	default:
		return false
	}
}

func cli(ctx context.Context, s *registrar.Service, args []string) error {
	a := registrar.Actor{CLI: true}
	pos, flags, err := splitFlags(args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return cliBad("missing command")
	}
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
	}
	rest := []string{}
	if len(pos) > 2 {
		rest = pos[2:]
	}

	var handled bool
	switch pos[0] {
	case "member":
		handled, err = cliMember(ctx, s, a, sub, rest, flags)
	case "invite":
		handled, err = cliInvite(s, a, sub, rest, flags)
	case "device":
		handled, err = cliDevice(ctx, s, a, sub, rest, flags)
	case "name":
		handled, err = cliName(s, a, sub, rest, flags)
	case "audit":
		return cliAudit(s, sub, rest, flags)
	case "sync":
		return cliSync(ctx, s, sub, rest, flags)
	}
	if handled {
		return err
	}
	fmt.Print(usage)
	return cliBad("unknown command %q", strings.TrimSpace(pos[0]+" "+sub))
}

func cliAudit(s *registrar.Service, sub string, rest []string, flags map[string]string) error {
	if err := checkAllowedFlags(flags); err != nil {
		return err
	}
	if err := checkExactArgs(rest, 0, "audit [count]"); err != nil {
		return err
	}
	n := 50
	if sub != "" {
		var err error
		n, err = strconv.Atoi(sub)
		if err != nil || n <= 0 {
			return cliBad("invalid audit count %q", sub)
		}
	}
	entries, err := s.ListAuditLog(n)
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(entries)+1)
	rows = append(rows, []string{"WHEN", "ACTOR", "ACTION", "TARGET", "DETAIL"})
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		rows = append(rows, []string{ts(e.At), e.Actor, e.Action, e.Target, e.Detail})
	}
	table(rows)
	return nil
}

func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func sanitizeCLICell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func tableTo(w io.Writer, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		clean := make([]string, len(r))
		for i, cell := range r {
			clean[i] = sanitizeCLICell(cell)
		}
		fmt.Fprintln(tw, strings.Join(clean, "\t"))
	}
	tw.Flush()
}

func cliSync(ctx context.Context, s *registrar.Service, sub string, rest []string, flags map[string]string) error {
	return cliSyncWithIO(ctx, s, sub, rest, flags, os.Stdin, os.Stdout, os.Stderr, stdinIsTerminal)
}

func cliSyncWithIO(
	ctx context.Context,
	s *registrar.Service,
	sub string,
	rest []string,
	flags map[string]string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	isTTY func() bool,
) error {
	if err := checkAllowedFlags(flags, "accept-drift"); err != nil {
		return err
	}
	if sub != "" {
		return cliBad("unexpected argument %q (usage: registrar sync [--accept-drift])", sub)
	}
	if err := checkExactArgs(rest, 0, "sync [--accept-drift]"); err != nil {
		return err
	}
	acceptDrift, err := parseBoolFlag(flags, "accept-drift")
	if err != nil {
		return err
	}
	if !acceptDrift {
		if err := s.Sync(ctx); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "in sync")
		return nil
	}

	plan, err := s.PlanSyncRetirements(ctx)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		if err := s.Sync(ctx); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "in sync (no devices retired)")
		return nil
	}

	pen := s.PenName()
	if pen == "" {
		return cliBad("cannot determine pen name for confirmation")
	}
	fmt.Fprintf(stderr, "WARNING: The following %d live device(s) in pen %s will be retired:\n", len(plan), pen)
	rows := make([][]string, 0, len(plan)+1)
	rows = append(rows, []string{"ID", "MEMBER", "NAME", "KIND", "HS_NODE", "IPV4", "REASON"})
	for _, r := range plan {
		ip := r.IPv4
		if ip == "" {
			ip = "-"
		}
		rows = append(rows, []string{
			strconv.FormatInt(r.DeviceID, 10),
			sanitizeCLICell(r.Member),
			sanitizeCLICell(r.Name),
			sanitizeCLICell(r.Kind),
			sanitizeCLICell(r.HSNodeID),
			sanitizeCLICell(ip),
			sanitizeCLICell(r.Reason),
		})
	}
	tableTo(stderr, rows)

	if isTTY == nil || !isTTY() {
		return cliBad("sync --accept-drift requires an interactive terminal to confirm retiring %d device(s)", len(plan))
	}
	fmt.Fprintf(stderr, "Type the pen name (%s) to confirm: ", pen)
	line, readErr := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("read confirmation: %w", readErr)
	}
	confirm := strings.TrimRight(line, "\r\n")
	if confirm != pen {
		return cliBad("confirmation did not match %q; aborted", pen)
	}
	retired, err := s.SyncAcceptDrift(ctx, registrar.Actor{CLI: true}, plan)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "in sync (retired %d device(s))\n", retired)
	return nil
}

func handles(s *registrar.Service) (map[int64]string, error) {
	ms, err := s.ListMembers()
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(ms))
	for _, m := range ms {
		out[m.ID] = m.Handle
	}
	return out, nil
}

func nameOr(names map[int64]string, id *int64, def string) string {
	if id == nil {
		return def
	}
	return names[*id]
}
