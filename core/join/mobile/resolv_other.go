//go:build !((darwin || ios) && cgo)

package mobile

import "net/netip"

func systemUpstreamDNS() []netip.Addr {
	return nil
}
