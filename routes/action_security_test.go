package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSignedActionFormIsNotBlockedByExistingSessionCSRF(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/notification-actions/signed-token", nil)
	r.AddCookie(&http.Cookie{Name: "sap_access", Value: "existing-session"})
	w := httptest.NewRecorder()
	CSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("signed action was blocked by session CSRF: %d", w.Code)
	}
}
