package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/ratelimit"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/stats"
)

// ----------------------------------------------------------------- public --

// PublicHandlerOptions configures rate-limiting and proxy trust for PublicHandlerWithOptions.
type PublicHandlerOptions struct {
	RedeemTotalLimit             int
	RedeemTotalWindow            time.Duration
	PenCodeFailLimit             int
	PenCodeFailWindow            time.Duration
	PenWideAlertLimit            int
	PenWideAlertWindow           time.Duration
	TrustedProxies               []netip.Prefix
	DisableDefaultTrustedProxies bool
	JoinPageDir                  string
	JoinPageBundleDir            string
	JoinPageOwnerUID             uint32
}

// PublicHandler serves the one thing reachable from the internet: redeeming
// an invite or pen code. Mounted by the edge at https://<public host>/hogman/.
func PublicHandler(s *registrar.Service) http.Handler {
	return PublicHandlerWithOptions(s, PublicHandlerOptions{})
}

func PublicHandlerWithRateLimit(s *registrar.Service, redeemLimit int, window time.Duration) http.Handler {
	return PublicHandlerWithOptions(s, PublicHandlerOptions{
		RedeemTotalLimit:  redeemLimit,
		RedeemTotalWindow: window,
	})
}

func PublicHandlerWithOptions(s *registrar.Service, opts PublicHandlerOptions) http.Handler {
	logger := s.Logger()
	if opts.RedeemTotalLimit <= 0 {
		opts.RedeemTotalLimit = 30
	}
	if opts.RedeemTotalWindow <= 0 {
		opts.RedeemTotalWindow = time.Minute
	}
	if opts.PenCodeFailLimit <= 0 {
		opts.PenCodeFailLimit = 5
	}
	if opts.PenCodeFailWindow <= 0 {
		opts.PenCodeFailWindow = 5 * time.Minute
	}
	if opts.PenWideAlertLimit <= 0 {
		opts.PenWideAlertLimit = 30
	}
	if opts.PenWideAlertWindow <= 0 {
		opts.PenWideAlertWindow = 5 * time.Minute
	}
	trustedProxies := opts.TrustedProxies
	if len(trustedProxies) == 0 && !opts.DisableDefaultTrustedProxies {
		trustedProxies = DefaultTrustedProxyCIDRs()
	}

	totalLimit48 := max(opts.RedeemTotalLimit*2, 60)
	failLimit48 := max(opts.PenCodeFailLimit*3, 15)
	totalLim := ratelimit.NewWindow[string](opts.RedeemTotalLimit, opts.RedeemTotalWindow, 4096)
	// Coarse IPv6 /48 buckets limit attackers rotating through /64 subnets on the
	// same allocation. Trade-off: large mobile carriers can share a /48 across
	// subscribers, so the /48 limits are set higher (2x total, 3x fail) while the
	// pen-wide burst monitor remains alert-only.
	totalLim48 := ratelimit.NewWindow[string](totalLimit48, opts.RedeemTotalWindow, 4096)
	failLim := ratelimit.NewWindow[string](opts.PenCodeFailLimit, opts.PenCodeFailWindow, 8192)
	failLim48 := ratelimit.NewWindow[string](failLimit48, opts.PenCodeFailWindow, 8192)
	penWideAlertLim := ratelimit.NewWindow[string](opts.PenWideAlertLimit, opts.PenWideAlertWindow, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /hogman/v1/redeem", func(w http.ResponseWriter, r *http.Request) {
		if s.IsRenewOnly() {
			writeError(logger, w, httpForbidden("this pen is woken for renewal only; invites and new devices are unavailable until renewal"))
			return
		}
		now := s.Clock()
		rawIP := clientIPFromTrustedProxies(r, trustedProxies)
		ipKey := ratelimit.Key(rawIP)
		ipKey48 := ratelimit.CoarseIPv6Key(rawIP)
		if ok, retry := totalLim.Allow(ipKey, now); !ok {
			writeError(logger, w, &apiError{
				status:     http.StatusTooManyRequests,
				msg:        "too many requests; try again shortly",
				retryAfter: retry,
			})
			return
		}
		if ipKey48 != "" {
			if ok, retry := totalLim48.Allow(ipKey48, now); !ok {
				writeError(logger, w, &apiError{
					status:     http.StatusTooManyRequests,
					msg:        "too many requests; try again shortly",
					retryAfter: retry,
				})
				return
			}
		}
		var in struct {
			Token   string `json:"token"`
			Handle  string `json:"handle"`
			Purpose string `json:"purpose"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		ok, retry, releaseFail := failLim.Reserve(ipKey, opts.PenCodeFailLimit, now)
		if !ok {
			writeError(logger, w, &apiError{
				status:     http.StatusTooManyRequests,
				msg:        "too many failed attempts; try again shortly",
				retryAfter: retry,
			})
			return
		}
		var releaseFail48 func()
		if ipKey48 != "" {
			var ok48 bool
			var retry48 int
			ok48, retry48, releaseFail48 = failLim48.Reserve(ipKey48, failLimit48, now)
			if !ok48 {
				releaseFail()
				writeError(logger, w, &apiError{
					status:     http.StatusTooManyRequests,
					msg:        "too many failed attempts; try again shortly",
					retryAfter: retry48,
				})
				return
			}
		}
		keepFail := false
		defer func() {
			if !keepFail {
				releaseFail()
				if releaseFail48 != nil {
					releaseFail48()
				}
			}
		}()
		enr, err := s.RedeemWithPurpose(r.Context(), in.Token, strings.ToLower(strings.TrimSpace(in.Handle)), in.Purpose)
		if err != nil {
			var de *registrar.Error
			if errors.As(err, &de) && de.InvalidToken {
				keepFail = true
				if ok, _ := penWideAlertLim.Allow("pen", now); !ok {
					s.RecordPenCodeBruteForceAlert(fmt.Sprintf("%d/%s", opts.PenWideAlertLimit, opts.PenWideAlertWindow))
				}
			}
			writeError(logger, w, err)
			return
		}
		writeJSON(w, http.StatusCreated, enr)
	})
	// What a joining device needs before it is on the mesh. Nothing secret.
	mux.HandleFunc("GET /hogman/v1/network", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.NetworkInfo())
	})
	if strings.TrimSpace(opts.JoinPageDir) != "" || strings.TrimSpace(opts.JoinPageBundleDir) != "" {
		sh := newStartScriptHandler(s.PublicHost(), opts.JoinPageDir, opts.JoinPageBundleDir, opts.JoinPageOwnerUID, logger)
		mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
			sh.serve(w, r, "start.sh")
		})
		mux.HandleFunc("GET /start.ps1", func(w http.ResponseWriter, r *http.Request) {
			sh.serve(w, r, "start.ps1")
		})
	}
	return recoverAndLog(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" {
			pattern = stats.OtherRoute
		}
		t0 := time.Now()
		rec := stats.NewStatusRecorder(w)
		mux.ServeHTTP(rec, r)
		s.Stats().PublicHTTP.Record(pattern, rec.Status(), time.Since(t0))
	}))
}
