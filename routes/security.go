package routes

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"

	"gateway/services"
)

func allowedOrigins() map[string]bool {
	configured := os.Getenv("CORS_ALLOWED_ORIGINS")
	if configured == "" && os.Getenv("APP_ENV") != "prod" && os.Getenv("APP_ENV") != "production" {
		configured = "http://localhost:3000,http://localhost:3002,http://localhost:7100,http://127.0.0.1:3000,http://127.0.0.1:3002,http://127.0.0.1:7100"
	}
	allowed := map[string]bool{}
	for _, origin := range strings.Split(configured, ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			allowed[origin] = true
		}
	}
	return allowed
}

func validCSRF(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	cookie, err := r.Cookie("sap_csrf")
	if err != nil || len(cookie.Value) < 32 {
		return false
	}
	header := r.Header.Get("X-CSRF-Token")
	return len(header) == len(cookie.Value) && subtle.ConstantTimeCompare([]byte(header), []byte(cookie.Value)) == 1
}

func hasWebSessionCookie(r *http.Request) bool {
	for _, name := range []string{"sap_access", "sap_refresh"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			return true
		}
	}
	return false
}

func csrfExempt(path string) bool {
	// Signed, single-use action forms carry their own unguessable capability and
	// must also work when the approver already has an SA Portal session cookie.
	return path == "/api/v1/auth/login" || path == "/api/v1/auth/mfa/verify" || strings.HasPrefix(path, "/api/v1/notification-actions/")
}

// CSRF protects cookie-authenticated mutations. An explicit Origin allowlist
// adds a second browser boundary; bearer-only native requests are unaffected.
func CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if csrfExempt(r.URL.Path) || !hasWebSessionCookie(r) || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !allowedOrigins()[origin] {
			services.Error(w, r, services.Forbidden("request origin is not allowed"))
			return
		}
		if !validCSRF(r) {
			services.Error(w, r, services.Forbidden("invalid CSRF token"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
