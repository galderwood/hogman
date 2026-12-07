//go:build (darwin || ios) && cgo

package mobile

/*
#cgo LDFLAGS: -lresolv
#include <arpa/inet.h>
#include <netinet/in.h>
#include <resolv.h>
#include <string.h>

static int hogman_darwin_dns_servers(char out[][INET6_ADDRSTRLEN], int max_out) {
	struct __res_state st;
	memset(&st, 0, sizeof(st));
	if (res_ninit(&st) != 0) {
		return 0;
	}
	union res_sockaddr_union addrs[16];
	int cap = max_out;
	if (cap > 16) {
		cap = 16;
	}
	int n = res_getservers(&st, addrs, cap);
	int written = 0;
	for (int i = 0; i < n && written < max_out; i++) {
		char buf[INET6_ADDRSTRLEN];
		memset(buf, 0, sizeof(buf));
		if (addrs[i].sin.sin_family == AF_INET) {
			if (inet_ntop(AF_INET, &addrs[i].sin.sin_addr, buf, sizeof(buf)) != NULL) {
				strncpy(out[written], buf, INET6_ADDRSTRLEN - 1);
				out[written][INET6_ADDRSTRLEN - 1] = '\0';
				written++;
			}
		} else if (addrs[i].sin6.sin6_family == AF_INET6) {
			if (inet_ntop(AF_INET6, &addrs[i].sin6.sin6_addr, buf, sizeof(buf)) != NULL) {
				strncpy(out[written], buf, INET6_ADDRSTRLEN - 1);
				out[written][INET6_ADDRSTRLEN - 1] = '\0';
				written++;
			}
		}
	}
	res_ndestroy(&st);
	return written;
}
*/
import "C"

import "net/netip"

// systemUpstreamDNS queries Darwin/iOS libresolv for the active physical
// network's DNS resolvers so self-hosted pens whose LoginServer lives inside
// zone still resolve cleanly while domain-matched NEDNSSettings are active.
func systemUpstreamDNS() []netip.Addr {
	var raw [MaxUpstreamDNS][C.INET6_ADDRSTRLEN]C.char
	n := int(C.hogman_darwin_dns_servers(&raw[0], C.int(MaxUpstreamDNS)))
	if n <= 0 {
		return nil
	}
	seen := make(map[netip.Addr]bool, n)
	var v4, v6 []netip.Addr
	for i := 0; i < n && i < MaxUpstreamDNS; i++ {
		s := C.GoString(&raw[i][0])
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsValid() || ip == SplitDNSStubIP || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}
