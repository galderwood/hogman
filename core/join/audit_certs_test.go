package main

import (
	"bytes"
	"testing"
)

func TestAuditCertsCLIRouting(t *testing.T) {
	t.Parallel()
	var gotArgs []string
	var gotJSON, gotExp bool
	h := cliHandlers{
		out:    &bytes.Buffer{},
		errOut: &bytes.Buffer{},
		auditCerts: func(args []string, o options) error {
			gotArgs = args
			gotJSON = o.jsonOut
			gotExp = o.includeExpired
			return nil
		},
	}
	if rc := runCLI([]string{"audit-certs", "--json", "--include-expired", "meadow"}, h); rc != 0 {
		t.Fatalf("runCLI audit-certs rc=%d, want 0", rc)
	}
	if len(gotArgs) != 1 || gotArgs[0] != "meadow" || !gotJSON || !gotExp {
		t.Fatalf("routed args=%v json=%v includeExpired=%v, want [meadow] true true", gotArgs, gotJSON, gotExp)
	}
}
