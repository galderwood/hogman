package acme

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// ChallengeDNSProvider adapts Backend to libdns interfaces for certmagic DNS-01.
type ChallengeDNSProvider struct {
	Backend Backend
}

func (p *ChallengeDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	type createdRec struct{ fqdn, value string }
	var created []createdRec

	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			return nil, fmt.Errorf("challenge DNS provider supports TXT records only, got %q", rr.Type)
		}
		fqdn := normalizeFQDN(libdns.AbsoluteName(rr.Name, zone))
		if err := p.Backend.SetTXT(ctx, fqdn, rr.Data); err != nil {
			for _, prev := range created {
				_ = p.Backend.DeleteTXT(context.Background(), prev.fqdn, prev.value)
			}
			return nil, err
		}
		created = append(created, createdRec{fqdn: fqdn, value: rr.Data})
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

func (p *ChallengeDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			continue
		}
		fqdn := normalizeFQDN(libdns.AbsoluteName(rr.Name, zone))
		err := p.Backend.DeleteTXT(ctx, fqdn, rr.Data)
		if err != nil {
			var cerr *ChallengeError
			if !errors.As(err, &cerr) || cerr.Status != http.StatusNotFound {
				return out, err
			}
		}
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

// dnsStepError marks errors originating from DNS record setup or propagation checks
// so failover logic never switches CAs when our own DNS is broken.
type dnsStepError struct{ err error }

func (e dnsStepError) Error() string { return e.err.Error() }
func (e dnsStepError) Unwrap() error { return e.err }

// precheckRefusalError marks a refusal from challenge-dns POST /v1/check BEFORE
// any ACME order was created (zero Let's Encrypt quota spent).
type precheckRefusalError struct{ err error }

func (e precheckRefusalError) Error() string { return e.err.Error() }
func (e precheckRefusalError) Unwrap() error { return e.err }

type dns01GateSolver struct {
	inner acmez.Solver
}

func (s dns01GateSolver) Present(ctx context.Context, ch acme.Challenge) error {
	if err := s.inner.Present(ctx, ch); err != nil {
		return dnsStepError{err: err}
	}
	return nil
}

func (s dns01GateSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	if waiter, ok := s.inner.(acmez.Waiter); ok {
		if err := waiter.Wait(ctx, ch); err != nil {
			return dnsStepError{err: err}
		}
	}
	return nil
}

func (s dns01GateSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	return s.inner.CleanUp(ctx, ch)
}
