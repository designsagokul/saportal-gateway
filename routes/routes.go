// Package routes — routes.go: upstream table and public-path policy.
package routes

import (
	"net/http"
	"os"

	"gateway/handler"
	"gateway/services"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// New builds the gateway handler: longest-prefix routing to upstream
// services with JWT edge verification and rate limiting.
func New(jwtm *services.Manager) http.Handler {
	gw := &handler.Gateway{
		JWT: jwtm,
		Routes: []handler.Route{
			{Prefix: "/api/v1/auth/", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/users", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/onboarding", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/requisitions", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/referrals", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/referral-policy", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/job-openings", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/candidates", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/organizations", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/customer-locations", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/roles", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/permissions", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/stage-master", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/expense-rates", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/audit-logs", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/settings", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/admin/labels", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/number-series", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/custom-fields", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/workflow-rules", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/workflow-subjects", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/admin/workflows", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/admin/automations", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/automation-events", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/workflows/", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/approval-delegations", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/workspace", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/workspaces", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/hierarchy", Upstream: getenv("IDENTITY_URL", "http://localhost:8001")},
			{Prefix: "/api/v1/clients", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/leads", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/projects", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/contacts", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/stage-requests", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/opportunity-documents", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/opportunity-items", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/opportunity-approvals", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
		{Prefix: "/api/v1/discount-requests", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/quotations", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/quotation-templates", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/stages", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/products", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/sales-targets", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/search", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/documents", Upstream: getenv("PROJECT_URL", "http://localhost:8002")},
			{Prefix: "/api/v1/daily-logs", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/attendance", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/visits", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/beat-plans", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/beat-tasks", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/collaboration-spaces", Upstream: getenv("TRACKING_URL", "http://localhost:8003")},
			{Prefix: "/api/v1/expenses", Upstream: getenv("EXPENSE_URL", "http://localhost:8004")},
			{Prefix: "/api/v1/trips", Upstream: getenv("EXPENSE_URL", "http://localhost:8004")},
			{Prefix: "/api/v1/claims", Upstream: getenv("EXPENSE_URL", "http://localhost:8004")},
			{Prefix: "/api/v1/dashboard", Upstream: getenv("ANALYTICS_URL", "http://localhost:8005")},
			{Prefix: "/api/v1/analytics", Upstream: getenv("ANALYTICS_URL", "http://localhost:8005")},
			{Prefix: "/api/v1/reports", Upstream: getenv("ANALYTICS_URL", "http://localhost:8005")},
			{Prefix: "/api/v1/dashboards", Upstream: getenv("ANALYTICS_URL", "http://localhost:8005")},
			{Prefix: "/api/v1/notifications", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/announcements", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/announcement-settings", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/notification-providers", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/notification-templates", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/notification-deliveries", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/notification-actions/", Upstream: getenv("NOTIFICATION_URL", "http://localhost:8006")},
			{Prefix: "/api/v1/timesheets", Upstream: getenv("TIMESHEETS_URL", "http://localhost:8008")},
			{Prefix: "/api/v1/leaves", Upstream: getenv("LEAVES_URL", "http://localhost:8009")},
			{Prefix: "/api/v1/payroll", Upstream: getenv("PAYROLL_URL", "http://localhost:8010")},
			{Prefix: "/api/v1/goals", Upstream: getenv("PAYROLL_URL", "http://localhost:8010")},
			{Prefix: "/api/v1/plr", Upstream: getenv("PAYROLL_URL", "http://localhost:8010")},
			{Prefix: "/api/v1/ai", Upstream: getenv("AI_URL", "http://localhost:8011")},
			{Prefix: "/api/v1/modules", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/records", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/automation-rules", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/automation-logs", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/orders", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/payments", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/service-orders", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/technicians", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/bug-reports", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/user-skills", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/request-types", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
			{Prefix: "/api/v1/tickets", Upstream: getenv("OPERATIONS_URL", "http://localhost:8012")},
		},
		// Endpoints reachable without a token.
		Public: map[string]bool{
			"/api/v1/auth/login":            true,
			"/api/v1/auth/mfa/verify":       true,
			"/api/v1/auth/refresh":          true,
			"/api/v1/auth/forgot-password":  true,
			"/api/v1/auth/reset-password":   true,
			"/api/v1/auth/signin-config":    true,
			"/api/v1/candidates/register":   true,
		},
		PublicPrefixes: []string{"/api/v1/notification-actions/", "/api/v1/auth/sso/"},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", Health("gateway"))
	mux.HandleFunc("GET /openapi.yaml", OpenAPI)
	mux.Handle("/", gw)
	return Chain(mux, Logger, CORS, CSRF, RateLimit(20, 100))
}
