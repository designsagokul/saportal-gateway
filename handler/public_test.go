package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gateway/services"
)

func TestPublicActionPrefixDoesNotExposeProviderAdministration(t *testing.T) {
	calls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	gw := &Gateway{JWT: services.NewManager("secret", time.Minute, time.Hour), Routes: []Route{{Prefix: "/api/v1/notification-", Upstream: upstream.URL}}, Public: map[string]bool{}, PublicPrefixes: []string{"/api/v1/notification-actions/"}}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/notification-actions/signed-token?channel=email", nil)
	response := httptest.NewRecorder()
	gw.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || calls != 1 {
		t.Fatalf("public action status=%d calls=%d", response.Code, calls)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/notification-providers", nil)
	response = httptest.NewRecorder()
	gw.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || calls != 1 {
		t.Fatalf("provider administration was public: status=%d calls=%d", response.Code, calls)
	}
}
