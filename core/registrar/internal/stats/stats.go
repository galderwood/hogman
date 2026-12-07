package stats

import (
	"net/http"
	"sync/atomic"
	"time"
)

// OtherRoute is the fallback bucket for any path or label outside the
// pre-registered low-cardinality allowlist.
const OtherRoute = "other"

// LatencySnapshot holds fixed-bucket millisecond latency counts.
type LatencySnapshot struct {
	Le5    uint64 `json:"le_5"`
	Le25   uint64 `json:"le_25"`
	Le100  uint64 `json:"le_100"`
	Le500  uint64 `json:"le_500"`
	Le2000 uint64 `json:"le_2000"`
	Gt2000 uint64 `json:"gt_2000"`
}

// LatencyBuckets accumulates latency observations into fixed millisecond buckets.
type LatencyBuckets struct {
	le5    atomic.Uint64
	le25   atomic.Uint64
	le100  atomic.Uint64
	le500  atomic.Uint64
	le2000 atomic.Uint64
	gt2000 atomic.Uint64
}

func (b *LatencyBuckets) Observe(d time.Duration) {
	if b == nil {
		return
	}
	ms := d.Milliseconds()
	switch {
	case ms <= 5:
		b.le5.Add(1)
	case ms <= 25:
		b.le25.Add(1)
	case ms <= 100:
		b.le100.Add(1)
	case ms <= 500:
		b.le500.Add(1)
	case ms <= 2000:
		b.le2000.Add(1)
	default:
		b.gt2000.Add(1)
	}
}

func (b *LatencyBuckets) Snapshot() LatencySnapshot {
	if b == nil {
		return LatencySnapshot{}
	}
	return LatencySnapshot{
		Le5:    b.le5.Load(),
		Le25:   b.le25.Load(),
		Le100:  b.le100.Load(),
		Le500:  b.le500.Load(),
		Le2000: b.le2000.Load(),
		Gt2000: b.gt2000.Load(),
	}
}

// RouteSnapshot is the JSON view of a single route template's counters.
type RouteSnapshot struct {
	S2xx  uint64          `json:"s2xx"`
	S3xx  uint64          `json:"s3xx"`
	S4xx  uint64          `json:"s4xx"`
	S5xx  uint64          `json:"s5xx"`
	LatMs LatencySnapshot `json:"lat_ms"`
}

// RouteCounters tracks status-class counts and latency buckets for one route template.
type RouteCounters struct {
	s2xx atomic.Uint64
	s3xx atomic.Uint64
	s4xx atomic.Uint64
	s5xx atomic.Uint64
	lat  LatencyBuckets
}

func (c *RouteCounters) Record(status int, d time.Duration) {
	if c == nil {
		return
	}
	switch {
	case status >= 200 && status < 300:
		c.s2xx.Add(1)
	case status >= 300 && status < 400:
		c.s3xx.Add(1)
	case status >= 400 && status < 500:
		c.s4xx.Add(1)
	case status >= 500:
		c.s5xx.Add(1)
	default:
		c.s2xx.Add(1)
	}
	c.lat.Observe(d)
}

func (c *RouteCounters) total() uint64 {
	return c.s2xx.Load() + c.s3xx.Load() + c.s4xx.Load() + c.s5xx.Load()
}

func (c *RouteCounters) Snapshot() RouteSnapshot {
	return RouteSnapshot{
		S2xx:  c.s2xx.Load(),
		S3xx:  c.s3xx.Load(),
		S4xx:  c.s4xx.Load(),
		S5xx:  c.s5xx.Load(),
		LatMs: c.lat.Snapshot(),
	}
}

// OpSnapshot is the JSON view of an internal operation's ok/failed counters.
type OpSnapshot struct {
	OK     uint64          `json:"ok"`
	Failed uint64          `json:"failed"`
	LatMs  LatencySnapshot `json:"lat_ms"`
}

// OpCounters tracks success/failure counts and fixed latency buckets for an operation.
type OpCounters struct {
	ok     atomic.Uint64
	failed atomic.Uint64
	lat    LatencyBuckets
}

func (o *OpCounters) Record(success bool, d time.Duration) {
	if o == nil {
		return
	}
	if success {
		o.ok.Add(1)
	} else {
		o.failed.Add(1)
	}
	o.lat.Observe(d)
}

func (o *OpCounters) Snapshot() OpSnapshot {
	if o == nil {
		return OpSnapshot{}
	}
	return OpSnapshot{
		OK:     o.ok.Load(),
		Failed: o.failed.Load(),
		LatMs:  o.lat.Snapshot(),
	}
}

// HTTPTable holds a fixed, immutable set of route-template counters plus an
// "other" fallback bucket so dynamic paths or unknown inputs can never grow
// label cardinality or leak path parameters.
type HTTPTable struct {
	routes map[string]*RouteCounters
	other  *RouteCounters
}

func NewHTTPTable(templates []string) *HTTPTable {
	m := make(map[string]*RouteCounters, len(templates)+1)
	for _, tpl := range templates {
		if tpl == "" || tpl == OtherRoute {
			continue
		}
		if _, exists := m[tpl]; !exists {
			m[tpl] = &RouteCounters{}
		}
	}
	other := &RouteCounters{}
	m[OtherRoute] = other
	return &HTTPTable{routes: m, other: other}
}

func (t *HTTPTable) Record(template string, status int, d time.Duration) {
	if t == nil {
		return
	}
	rc, ok := t.routes[template]
	if !ok {
		rc = t.other
	}
	rc.Record(status, d)
}

func (t *HTTPTable) Snapshot() map[string]RouteSnapshot {
	out := make(map[string]RouteSnapshot)
	if t == nil {
		return out
	}
	for k, rc := range t.routes {
		if rc.total() > 0 {
			out[k] = rc.Snapshot()
		}
	}
	return out
}

// StatusRecorder wraps http.ResponseWriter to capture the written HTTP status
// code while supporting http.ResponseController via Unwrap.
type StatusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func NewStatusRecorder(w http.ResponseWriter) *StatusRecorder {
	return &StatusRecorder{ResponseWriter: w, status: http.StatusOK}
}

func (r *StatusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *StatusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.wrote = true
	}
	return r.ResponseWriter.Write(b)
}

func (r *StatusRecorder) Status() int { return r.status }

func (r *StatusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// MeshRouteTemplates lists every bounded route template served by the registrar
// mesh API. Unknown paths are recorded under OtherRoute.
var MeshRouteTemplates = []string{
	"GET /api/me",
	"POST /api/billing/renew-token",
	"POST /api/pen/delete-token",
	"POST /api/devices",
	"DELETE /api/devices/{id}",
	"GET /api/device-keys",
	"DELETE /api/device-keys/{id}",
	"POST /api/names",
	"PATCH /api/names/{name}",
	"DELETE /api/names/{name}",
	"POST /api/acme/txt",
	"DELETE /api/acme/txt",
	"POST /api/acme/eab",
	"GET /api/directory",
	"POST /api/invites",
	"DELETE /api/invites/{id}",
	"GET /api/admin/members",
	"GET /api/admin/herd",
	"POST /api/admin/members/{handle}/{action}",
	"GET /api/admin/devices",
	"GET /api/admin/device-keys",
	"GET /api/admin/invites",
	"GET /api/admin/pen-code",
	"POST /api/admin/pen-code",
	"POST /api/admin/pen-code/extend",
	"DELETE /api/admin/pen-code",
	"POST /api/admin/pen-code/revoke-members",
	"GET /api/admin/audit",
}

// PublicRouteTemplates lists every bounded route template served by the
// registrar public HTTP listener.
var PublicRouteTemplates = []string{
	"POST /hogman/v1/redeem",
	"GET /hogman/v1/network",
	"GET /start",
	"GET /start.ps1",
}

// Snapshot is the JSON payload served on the local root-only admin Unix socket.
type Snapshot struct {
	Service    string                   `json:"service"`
	UptimeSec  int64                    `json:"uptime_sec"`
	HTTPMesh   map[string]RouteSnapshot `json:"http_mesh"`
	HTTPPublic map[string]RouteSnapshot `json:"http_public"`
	Policy     OpSnapshot               `json:"policy"`
	Sync       OpSnapshot               `json:"sync"`
	ACME       OpSnapshot               `json:"acme"`
}

// Stats aggregates all low-cardinality atomic counters for a registrar instance.
type Stats struct {
	startedAt  time.Time
	MeshHTTP   *HTTPTable
	PublicHTTP *HTTPTable
	Policy     OpCounters
	Sync       OpCounters
	ACME       OpCounters
}

func New(startedAt time.Time) *Stats {
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	return &Stats{
		startedAt:  startedAt,
		MeshHTTP:   NewHTTPTable(MeshRouteTemplates),
		PublicHTTP: NewHTTPTable(PublicRouteTemplates),
	}
}

func (s *Stats) Snapshot(now time.Time) Snapshot {
	if s == nil {
		return Snapshot{Service: "registrar", HTTPMesh: map[string]RouteSnapshot{}, HTTPPublic: map[string]RouteSnapshot{}}
	}
	uptime := int64(now.Sub(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return Snapshot{
		Service:    "registrar",
		UptimeSec:  uptime,
		HTTPMesh:   s.MeshHTTP.Snapshot(),
		HTTPPublic: s.PublicHTTP.Snapshot(),
		Policy:     s.Policy.Snapshot(),
		Sync:       s.Sync.Snapshot(),
		ACME:       s.ACME.Snapshot(),
	}
}
