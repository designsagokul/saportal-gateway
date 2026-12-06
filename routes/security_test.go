package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORSAllowsCredentialedConfiguredOrigin(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://portal.example.test")
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	r.Header.Set("Origin", "https://portal.example.test")
	w := httptest.NewRecorder()
	CORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://portal.example.test" || w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("credentialed CORS headers missing: %#v", w.Header())
	}
}

func TestCSRFRejectsMissingMismatchAndBadOrigin(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://portal.example.test")
	nextCalled := false
	h := CSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { nextCalled = true; w.WriteHeader(http.StatusNoContent) }))
	newRequest := func() (*http.Request, *httptest.ResponseRecorder) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
		r.AddCookie(&http.Cookie{Name: "sap_access", Value: "access"})
		r.AddCookie(&http.Cookie{Name: "sap_csrf", Value: "abcdefghijklmnopqrstuvwxyz123456"})
		r.Header.Set("Origin", "https://portal.example.test")
		return r, httptest.NewRecorder()
	}
	r, w := newRequest()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || nextCalled {
		t.Fatal("mutation without CSRF header was not rejected")
	}
	r, w = newRequest()
	r.Header.Set("X-CSRF-Token", "abcdefghijklmnopqrstuvwxyz123456")
	r.Header.Set("Origin", "https://evil.example.test")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || nextCalled {
		t.Fatal("mutation from disallowed origin was not rejected")
	}
	r, w = newRequest()
	r.Header.Set("X-CSRF-Token", "abcdefghijklmnopqrstuvwxyz123456")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !nextCalled {
		t.Fatal("valid CSRF and origin were rejected")
	}
}

func TestBearerClientDoesNotNeedCSRF(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	r.Header.Set("Authorization", "Bearer native-token")
	w := httptest.NewRecorder()
	CSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("native bearer request received status %d", w.Code)
	}
}
