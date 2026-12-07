package agent

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

//go:embed openassets/open.html openassets/open.css openassets/open.js
var openAssets embed.FS

var (
	openHTMLTmpl = template.Must(template.ParseFS(openAssets, "openassets/open.html"))
	openZoneRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

const (
	openChromeStoreURL  = "https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk"
	openFirefoxStoreURL = "https://addons.mozilla.org/firefox/addon/hogman/"
)

type openPageData struct {
	Zone               string
	HomeURL            string
	PACURL             string
	ChromeURL          string
	FirefoxURL         string
	ExtensionSupported bool
}

// sameLoopbackOrigin reports whether rawURL is an http:// URL whose Host
// matches reqHost exactly (case-insensitive).
func sameLoopbackOrigin(rawURL, reqHost string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil {
		return false
	}
	return strings.EqualFold(u.Host, strings.TrimSpace(reqHost))
}

// rejectOpenProbe enforces Fetch Metadata, Origin, and Referer isolation on the
// loopback /open handoff routes (/open, /open.css, /open.js) so arbitrary web
// pages cannot probe, frame, or read the local agent's handoff page or assets.
func rejectOpenProbe(w http.ResponseWriter, r *http.Request, expectedDest string) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if expectedDest == "document" || !sameLoopbackOrigin(origin, r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if !sameLoopbackOrigin(ref, r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if site != "" {
		if site != "none" && site != "same-origin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
	} else if dest != "" || mode != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	if dest != "" && dest != expectedDest {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	return false
}

func setOpenSecurityHeaders(w http.ResponseWriter, csp string) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

func validatedOpenTarget(zone, proxyAddr string) (normZone, homeURL, pacURL string, ok bool) {
	normZone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if !openZoneRE.MatchString(normZone) {
		return "", "", "", false
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(proxyAddr))
	if err != nil {
		return "", "", "", false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return "", "", "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", "", false
	}
	return normZone, "https://home." + normZone, "http://" + net.JoinHostPort(ip.Unmap().String(), portStr) + "/proxy.pac", true
}

func (a *Agent) serveOpenHTML(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if rejectOpenProbe(w, r, "document") {
		return
	}
	zone, homeURL, pacURL, ok := validatedOpenTarget(a.Cfg.Zone, a.Cfg.ProxyAddr)
	if !ok {
		http.Error(w, "invalid agent configuration", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := openHTMLTmpl.Execute(&buf, openPageData{
		Zone:               zone,
		HomeURL:            homeURL,
		PACURL:             pacURL,
		ChromeURL:          openChromeStoreURL,
		FirefoxURL:         openFirefoxStoreURL,
		ExtensionSupported: strings.HasSuffix(zone, ".pens.hogman.network"),
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csp := fmt.Sprintf("default-src 'self'; connect-src %s; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", homeURL)
	setOpenSecurityHeaders(w, csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func (a *Agent) serveOpenAsset(w http.ResponseWriter, r *http.Request, assetPath, contentType, expectedDest string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if rejectOpenProbe(w, r, expectedDest) {
		return
	}
	body, err := openAssets.ReadFile(assetPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	setOpenSecurityHeaders(w, "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
