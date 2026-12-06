package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gateway/services"
	"github.com/google/uuid"
)

func TestGatewayForwardsHttpOnlyCookieAsVerifiedBearer(t *testing.T) {
	const secret = "gateway-test-secret"
	manager := services.NewManager(secret, time.Minute, time.Hour)
	userID, orgID := uuid.New(), uuid.New()
	access, err := manager.IssueAccess(userID, orgID, services.RoleSuperAdmin, "admin@example.test")
	if err != nil {
		t.Fatal(err)
	}
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		if r.Header.Get("Authorization") != "Bearer "+access || r.Header.Get("X-User-Id") != userID.String() {
			t.Errorf("verified identity was not forwarded correctly")
		}
		if r.Header.Get("X-SA-Client-IP") != "198.51.100.24" {
			t.Errorf("gateway did not replace spoofed client IP: %q", r.Header.Get("X-SA-Client-IP"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	gw := &Gateway{JWT: manager, Routes: []Route{{Prefix: "/api/v1/users", Upstream: upstream.URL}}, Public: map[string]bool{}}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	r.RemoteAddr = "198.51.100.24:4321"
	r.Header.Set("X-SA-Client-IP", "203.0.113.99")
	r.AddCookie(&http.Cookie{Name: "sap_access", Value: access})
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !upstreamCalled {
		t.Fatalf("cookie request status=%d upstream=%v", w.Code, upstreamCalled)
	}
}

func TestGatewayRejectsRefreshTokenAsAccess(t *testing.T) {
	manager := services.NewManager("gateway-test-secret", time.Minute, time.Hour)
	refresh, _ := manager.IssueRefresh(uuid.New(), uuid.New(), services.RoleEmployee, "user@example.test")
	gw := &Gateway{JWT: manager, Routes: []Route{{Prefix: "/api/v1/users", Upstream: "http://127.0.0.1:1"}}, Public: map[string]bool{}}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	r.Header.Set("Authorization", "Bearer "+refresh)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh token accepted as access: status %d", w.Code)
	}
}
