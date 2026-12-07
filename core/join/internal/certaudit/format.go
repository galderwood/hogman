package certaudit

import (
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/ui"
)

func printCertAuditReport(u *ui.UI, rep Report, includeExpired bool) {
	shareCount := len(rep.KnownNames) - 1
	if shareCount < 0 {
		shareCount = 0
	}
	u.Say("Certificate Transparency audit for %s (source: %s)", rep.Zone, rep.Source)
	u.Say("Pen directory: %d known hostnames (home.%s + %d share(s))", len(rep.KnownNames), rep.Zone, shareCount)
	if len(rep.LocalCertWarnings) > 0 {
		u.Say("")
		for _, w := range rep.LocalCertWarnings {
			u.Say("! %s", w)
		}
	}
	if len(rep.Findings) == 0 {
		u.Say("No active certificates found in %s for %s.", rep.Source, rep.Zone)
	} else {
		u.Say("")
		u.Say("Active certificates:")
		for _, f := range rep.Findings {
			printFindingLine(u, f, false)
		}
	}
	if includeExpired && len(rep.Expired) > 0 {
		u.Say("")
		u.Say("Expired certificates:")
		for _, f := range rep.Expired {
			printFindingLine(u, f, true)
		}
	}
	u.Say("")
	if rep.OK {
		if !includeExpired && rep.ExpiredCount > 0 {
			u.Say("✓ No unexpected active certificates found (%d active checked, %d expired omitted; pass --include-expired to list them).",
				rep.ActiveChecked, rep.ExpiredCount)
		} else {
			u.Say("✓ No unexpected active certificates found (%d active checked).", rep.ActiveChecked)
		}
		return
	}
	u.Say("! %d unexpected active certificate(s) found (%d active checked).", rep.UnexpectedCount, rep.ActiveChecked)
	u.Say("  Note: recently stopped, renamed, or renewed share certificates remain active in public CT logs until expiry.")
	u.Say("  Investigate any hostname, issuer, or certificate serial you do not recognize.")
}

func printFindingLine(u *ui.UI, f Finding, expired bool) {
	icon := "✓"
	if f.Unexpected {
		icon = "!"
	}
	issuerLabel := f.IssuerOrg
	if issuerLabel == "" {
		issuerLabel = f.Issuer
	}
	if issuerLabel == "" {
		issuerLabel = "unknown issuer"
	}
	expLabel := "unknown expiry"
	if f.NotAfter != "" {
		if t, err := time.Parse(time.RFC3339, f.NotAfter); err == nil {
			if expired {
				expLabel = "expired " + t.Format("2006-01-02")
			} else {
				expLabel = "expires " + t.Format("2006-01-02")
			}
		}
	}
	if !f.Unexpected {
		if f.PriorRenewal {
			ref := ""
			if f.LatestID > 0 {
				ref = fmt.Sprintf(", crt.sh#%d", f.LatestID)
			}
			u.Say("  ~ %-42s (unverified: likely a previous renewal; %s, %s%s)", f.Name, issuerLabel, expLabel, ref)
			return
		}
		if f.LocalSerialMatch != nil && *f.LocalSerialMatch {
			u.Say("  %s %-42s (%s, local share cert verified, %s)", icon, f.Name, issuerLabel, expLabel)
			return
		}
		u.Say("  %s %-42s (%s, %s)", icon, f.Name, issuerLabel, expLabel)
		return
	}
	var notes []string
	if !f.Known {
		notes = append(notes, "UNEXPECTED NAME — not in pen directory")
	}
	if !f.ExpectedIssuer {
		notes = append(notes, "UNEXPECTED ISSUER: "+issuerLabel)
	}
	if f.LocalSerialMatch != nil && !*f.LocalSerialMatch {
		notes = append(notes, "KNOWN NAME — certificate not issued by this share")
	}
	ref := ""
	if f.LatestID > 0 {
		ref = fmt.Sprintf(", crt.sh#%d", f.LatestID)
	}
	if !f.ExpectedIssuer {
		u.Say("  %s %-42s (%s; %s%s)", icon, f.Name, strings.Join(notes, "; "), expLabel, ref)
		return
	}
	u.Say("  %s %-42s (%s; %s, %s%s)", icon, f.Name, strings.Join(notes, "; "), issuerLabel, expLabel, ref)
}
