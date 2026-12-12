package share

import (
	"context"
	"net/http"

	"github.com/libdns/libdns"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/join/internal/penacme"
)

// DNSStepError marks errors originating from DNS record setup or local DNS
// propagation checks so failover never switches CAs when DNS is at fault.
type DNSStepError = penacme.DNSStepError

// ACMEConfig configures a single-hostname DNS-01 ACME certificate manager.
type ACMEConfig = penacme.ACMEConfig

// meshTXTProvider wraps penacme.MeshTXTProvider for same-package unit tests.
type meshTXTProvider struct {
	hc      *http.Client
	penZone string
}

func (p *meshTXTProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return penacme.NewMeshTXTProvider(p.hc, p.penZone).AppendRecords(ctx, zone, recs)
}

func (p *meshTXTProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return penacme.NewMeshTXTProvider(p.hc, p.penZone).DeleteRecords(ctx, zone, recs)
}

func isDuplicateCertRateLimitErr(err error) bool {
	return acmeutil.IsDuplicateCertRateLimitErr(err)
}

// ShouldFailoverACME delegates to penacme.ShouldFailoverACME.
func ShouldFailoverACME(err error) bool {
	return penacme.ShouldFailoverACME(err)
}

// ACMEConfigFromEnv delegates to penacme.ACMEConfigFromEnv.
func ACMEConfigFromEnv(zone, host, storageDir string, hc *http.Client) ACMEConfig {
	return penacme.ACMEConfigFromEnv(zone, host, storageDir, hc)
}
