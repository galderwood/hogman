package share

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func Stop(dir string, c *state.ShareConfig) {
	platform.StopShareService(c)
	StopProcess(dir)
}

func StopProcess(dir string) {
	platform.StopPIDFile(filepath.Join(dir, "share.pid"), 5*time.Second)
}

func StopUsageError(zone string, u *ui.UI) error {
	all := state.AllShares("")
	dirs := all
	if resolvedZone, err := ResolveZoneFilter(all, zone, u); err == nil {
		dirs = state.AllShares(resolvedZone)
	}
	if len(dirs) == 0 {
		return clierr.UsageErrorf("usage: hogman share stop <name>\n  This computer currently shares nothing.")
	}
	return clierr.UsageErrorf("usage: hogman share stop <name>%s", FormatActiveSharesHint(dirs))
}

func Find(name, zone string, u *ui.UI) (string, error) {
	query := NormalizeLookup(name)
	all := state.AllShares("")
	resolvedZone, err := ResolveZoneFilter(all, zone, u)
	if err != nil {
		return "", err
	}
	dirs := state.AllShares(resolvedZone)
	var hits []string
	for _, d := range dirs {
		if MatchesLookup(filepath.Base(d), filepath.Base(filepath.Dir(d)), query) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 0:
		if len(dirs) > 0 {
			return "", clierr.Errorf("this computer doesn't share anything called %s%s", strings.TrimSpace(name), FormatActiveSharesHint(dirs))
		}
		return "", clierr.Errorf("this computer doesn't share anything called %s (see: hogman share list)", strings.TrimSpace(name))
	case 1:
		return hits[0], nil
	}
	if u.IsTerminal() {
		u.Say("%s is shared on more than one pen:", query)
		for i, d := range hits {
			u.Say("  %d) %s", i+1, filepath.Base(filepath.Dir(d)))
		}
		ans := strings.TrimSpace(u.Ask(fmt.Sprintf("  Choose a pen [1-%d]: ", len(hits))))
		idx, err := strconv.Atoi(ans)
		if err != nil || idx < 1 || idx > len(hits) {
			return "", clierr.Errorf("cancelled: choose a number between 1 and %d (or pass --pen <zone>)", len(hits))
		}
		return hits[idx-1], nil
	}
	return "", clierr.Errorf("%s is shared on more than one pen here; pick one with --pen <zone> or set HOGMAN_PEN", query)
}

func StopCmd(name, pen string, force bool, u *ui.UI) error {
	dir, err := Find(name, pen, u)
	if err != nil {
		return err
	}
	c, err := state.LoadShare(dir)
	if err != nil {
		return err
	}
	u.Step("Taking down %s", c.URL())
	stopSpin := u.Spin("Stopping %s", c.URL())
	err = RemoveWithOptions(dir, c, 30*time.Second, force, u)
	stopSpin.Stop()
	if err != nil {
		return err
	}
	if c.PrivateName {
		u.Say("\n✓ %s is down, and its private name is retired.", c.URL())
	} else {
		u.Say("\n✓ %s is down, and the name is free again.", c.URL())
	}
	return nil
}

// RemoveLocalOnly stops a share's process and login service and deletes its
// local state without contacting the pen server (used when the pen has been
// confirmed deleted via 410 Gone).
func RemoveLocalOnly(dir string, c *state.ShareConfig) error {
	Stop(dir, c)
	if c != nil && c.Name != "" && c.Zone != "" {
		purgeShareCertWarn(dir, c.FQDN())
	}
	return os.RemoveAll(dir)
}

// RemoveForLeave tears down a share during `hogman leave`, bounding network
// wait and cleaning up local state even if the pen already removed it or is
// unreachable.
func RemoveForLeave(dir string, c *state.ShareConfig, u *ui.UI) error {
	return RemoveWithOptions(dir, c, 15*time.Second, true, u)
}

type shareStopOpenFunc func(ctx context.Context, dir string, c *state.ShareConfig) (io.Closer, *agent.Agent, *http.Client, func(context.Context) bool, error)

type shareStopGiveBackFunc func(ctx context.Context, hc *http.Client, c *state.ShareConfig, checkNeedsLogin func(context.Context) bool, u *ui.UI) error

func RemoveWithOptions(dir string, c *state.ShareConfig, timeout time.Duration, cleanupOnUnreachable bool, u *ui.UI) error {
	penDir := ""
	if c != nil && c.Zone != "" {
		penDir = state.StateDir(c.Zone)
	}
	return removeWithDeps(dir, c, timeout, cleanupOnUnreachable, u, penDir, func(ctx context.Context, dir string, c *state.ShareConfig) (io.Closer, *agent.Agent, *http.Client, func(context.Context) bool, error) {
		node, shareAgent, hc, err := OpenNode(ctx, dir, c)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		return node, shareAgent, hc, mesh.TsnetNeedsLogin(node), nil
	}, GiveBackWith)
}

func removeWithDeps(
	dir string,
	c *state.ShareConfig,
	timeout time.Duration,
	cleanupOnUnreachable bool,
	u *ui.UI,
	penDir string,
	openFn shareStopOpenFunc,
	giveBackFn shareStopGiveBackFunc,
) error {
	Stop(dir, c)
	purgeCert := func() {
		if c != nil && c.Name != "" && c.Zone != "" {
			purgeShareCertWarn(dir, c.FQDN())
		}
	}
	tryUnshareTombstone := func(mgr *penlockrt.Manager) {
		if mgr == nil || !mgr.IsLocked() || penDir == "" || c == nil || c.Name == "" || c.Zone == "" {
			return
		}
		unshareCtx, unshareCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer unshareCancel()
		unshared, uerr := publishLocalSiteUnshare(unshareCtx, penDir, c.FQDN())
		if uerr != nil {
			u.Note("could not publish Pen Lock unshare tombstone for %s (%v)", c.FQDN(), link.SingleLine(uerr.Error()))
		} else if unshared {
			u.Note("published Pen Lock unshare tombstone for %s", c.FQDN())
		}
	}
	// Never got as far as joining the pen (its one-time key is still unused,
	// or has expired): there's nothing on the pen to give back.
	if _, err := os.Stat(filepath.Join(dir, "authkey")); err == nil {
		u.Note("%s never came up; removed it from this computer", c.URL())
		purgeCert()
		return os.RemoveAll(dir)
	}
	// M-8: load local Pen Lock state BEFORE dialing home.<zone> so locked shares
	// keep home.<zone> pinned to CoreNodePubKey (never falling back to DNS).
	mgr, mgrErr := penlockrt.NewManager(dir, nil)
	if mgrErr != nil {
		if cleanupOnUnreachable {
			u.Note("invalid pen lock state for %s (%v); cleaned up local files without contacting the pen", c.URL(), link.SingleLine(mgrErr.Error()))
			purgeCert()
			return os.RemoveAll(dir)
		}
		return clierr.Errorf("invalid pen lock state for %s: %v", c.URL(), mgrErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	node, shareAgent, hc, checkNeedsLogin, err := openFn(ctx, dir, c)
	if err != nil {
		if IsPermanent(err) {
			tryUnshareTombstone(mgr)
			u.Note("%s was already removed from the pen; cleaned up local files", c.URL())
			purgeCert()
			return os.RemoveAll(dir)
		}
		if cleanupOnUnreachable {
			tryUnshareTombstone(mgr)
			u.Note("could not reach the pen for %s (%v); cleaned up local files (check your home page to remove the server if it is still listed)", c.URL(), link.SingleLine(err.Error()))
			purgeCert()
			return os.RemoveAll(dir)
		}
		return clierr.Errorf("could not reach the pen (%v).\n  Remove the server on your home page instead, then delete %s", err, dir)
	}
	if mgr != nil && mgr.IsLocked() && shareAgent != nil {
		shareAgent.PenLock = mgr
	}
	err = giveBackFn(ctx, hc, c, checkNeedsLogin, u)
	if node != nil {
		_ = node.Close()
	}
	if err != nil {
		if cleanupOnUnreachable {
			tryUnshareTombstone(mgr)
			u.Note("could not give back %s (%v); cleaned up local files", c.URL(), link.SingleLine(err.Error()))
			purgeCert()
			return os.RemoveAll(dir)
		}
		return clierr.Errorf("%v\n  Local files remain in %s; run 'hogman share stop %s --force' to remove them.", err, dir, c.Name)
	}
	tryUnshareTombstone(mgr)
	purgeCert()
	return os.RemoveAll(dir)
}
