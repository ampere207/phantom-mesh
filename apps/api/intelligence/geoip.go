package intelligence

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/phantommesh/api/core/config"
)

// GeoInfo is the location / network owner of an IP address.
type GeoInfo struct {
	Country string
	City    string
	ASN     string
	ASNOrg  string
}

// GeoIPService resolves attacker IPs to country, city and ASN.
// It is disabled by default because it sends attacker IPs to a third-party
// lookup service (GEOIP_ENABLED=true turns it on). Private, loopback and
// otherwise non-routable addresses are never looked up.
type GeoIPService struct {
	enabled  bool
	endpoint string
	client   *http.Client

	mu    sync.Mutex
	cache map[string]geoCacheEntry
}

type geoCacheEntry struct {
	info    GeoInfo
	expires time.Time
}

const geoCacheTTL = 24 * time.Hour
const geoCacheMax = 10000

func NewGeoIPService(cfg config.GeoIPConfig) *GeoIPService {
	return &GeoIPService{
		enabled:  cfg.Enabled,
		endpoint: cfg.Endpoint,
		client:   &http.Client{Timeout: 5 * time.Second},
		cache:    map[string]geoCacheEntry{},
	}
}

func (g *GeoIPService) Enabled() bool { return g.enabled }

// Lookup returns location data for ip. ok is false when nothing could be resolved.
func (g *GeoIPService) Lookup(ctx context.Context, ip string) (GeoInfo, bool) {
	if !g.enabled || !IsPublicIP(ip) {
		return GeoInfo{}, false
	}

	g.mu.Lock()
	if e, found := g.cache[ip]; found && time.Now().Before(e.expires) {
		g.mu.Unlock()
		return e.info, true
	}
	g.mu.Unlock()

	info, err := g.fetch(ctx, ip)
	if err != nil {
		return GeoInfo{}, false
	}

	g.mu.Lock()
	if len(g.cache) >= geoCacheMax {
		g.cache = map[string]geoCacheEntry{} // simple bounded cache: reset when full
	}
	g.cache[ip] = geoCacheEntry{info: info, expires: time.Now().Add(geoCacheTTL)}
	g.mu.Unlock()
	return info, true
}

func (g *GeoIPService) fetch(ctx context.Context, ip string) (GeoInfo, error) {
	u := strings.TrimRight(g.endpoint, "/") + "/" + url.PathEscape(ip) + "?fields=status,message,country,city,as,org"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return GeoInfo{}, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return GeoInfo{}, err
	}
	defer resp.Body.Close()

	var body struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Country string `json:"country"`
		City    string `json:"city"`
		AS      string `json:"as"`
		Org     string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return GeoInfo{}, err
	}
	if body.Status != "success" {
		return GeoInfo{}, fmt.Errorf("geoip lookup failed: %s", body.Message)
	}

	// "as" looks like "AS15169 Google LLC".
	asn, asnOrg := body.AS, body.Org
	if i := strings.IndexByte(body.AS, ' '); i > 0 {
		asn = body.AS[:i]
		if asnOrg == "" {
			asnOrg = body.AS[i+1:]
		}
	}
	return GeoInfo{Country: body.Country, City: body.City, ASN: asn, ASNOrg: asnOrg}, nil
}

// IsPublicIP reports whether ip is a globally routable unicast address.
func IsPublicIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return !(parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() ||
		parsed.IsLinkLocalMulticast() || parsed.IsMulticast() || parsed.IsUnspecified())
}
