// Package handler — proxy.go: reverse-proxy core of the gateway.
package handler

import (
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"

	"gateway/services"
)

// Route maps a path prefix to an upstream service base URL.
type Route struct {
	Prefix   string
	Upstream string
}

// Gateway reverse-proxies /api/v1/* to the owning data service.
type Gateway struct {
	JWT            *services.Manager
	Routes         []Route
	Public         map[string]bool
	PublicPrefixes []string

	once     sync.Once
	resolved []resolvedRoute
}

type resolvedRoute struct {
	prefix   string
	upstream *url.URL
}

// directClientIP is the socket peer observed by the gateway. Replacing the
// internal header on every request prevents external callers from spoofing it.
func directClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return ip.String()
}

func (g *Gateway) resolve() {
	g.resolved = make([]resolvedRoute, 0, len(g.Routes))
	for _, rt := range g.Routes {
		u, err := url.Parse(rt.Upstream)
		if err != nil {
			slog.Error("bad upstream url, skipped", "url", rt.Upstream, "err", err)
			continue
		}
		g.resolved = append(g.resolved, resolvedRoute{rt.Prefix, u})
	}
	// Longest prefix wins (e.g. /api/v1/expense-rates before /api/v1/expenses).
	sort.Slice(g.resolved, func(i, j int) bool {
		return len(g.resolved[i].prefix) > len(g.resolved[j].prefix)
	})
}

// ServeHTTP authenticates (unless public) and proxies the request.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.once.Do(g.resolve)

	// 1. Find the upstream by longest prefix match.
	var upstream *url.URL
	for _, rt := range g.resolved {
		if strings.HasPrefix(r.URL.Path, rt.prefix) {
			upstream = rt.upstream
			break
		}
	}
	if upstream == nil {
		services.Error(w, r, services.NotFound("no route for this path"))
		return
	}

	// 2. Auth: verify a bearer token or the web HttpOnly access cookie. The
	// cookie value is forwarded as a bearer token so every upstream re-verifies it.
	if !g.isPublic(r.URL.Path) {
		token := ""
		h := r.Header.Get("Authorization")
		if strings.HasPrefix(h, "Bearer ") {
			token = strings.TrimPrefix(h, "Bearer ")
		} else if cookie, err := r.Cookie("sap_access"); err == nil {
			token = cookie.Value
		}
		if token == "" {
			services.Error(w, r, services.Unauthorized("missing access credentials"))
			return
		}
		claims, err := g.JWT.Parse(token)
		if err != nil || claims.TokenType != "access" {
			services.Error(w, r, services.Unauthorized("invalid or expired token"))
			return
		}
		r.Header.Set("Authorization", "Bearer "+token)
		// Propagate identity headers for observability/upstream use.
		r.Header.Set("X-User-Id", claims.Subject)
		r.Header.Set("X-Org-Id", claims.OrgID.String())
		r.Header.Set("X-User-Role", string(claims.Role))
	}

	// 3. Proxy. Replace the client-IP header even for public auth endpoints.
	clientIP := directClientIP(r)
	r.Header.Del("X-SA-Client-IP")
	if clientIP != "" {
		r.Header.Set("X-SA-Client-IP", clientIP)
	}
	// Upstream services also run a CORS middleware for direct dev access;
	// strip those headers so the gateway is the only CORS authority.
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.ModifyResponse = func(res *http.Response) error {
		for k := range res.Header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				res.Header.Del(k)
			}
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/v1/notification-actions/") {
			path = "/api/v1/notification-actions/[redacted]"
		}
		slog.Error("upstream error", "upstream", upstream.Host, "path", path, "err", err)
		services.Error(w, r, &services.APIError{
			Status: http.StatusBadGateway, Code: "upstream_unavailable", Message: "service unavailable"})
	}
	proxy.ServeHTTP(w, r)
}
