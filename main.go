// API Gateway: single public entrypoint.
// Routing, JWT edge-verification, rate limiting; proxies to data services.
package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"gateway/config"
	"gateway/routes"
	"gateway/services"
)

func main() {
	cfg := config.Load("gateway")
	jwtm := services.NewManager(cfg.JWTSecret, cfg.JWTAccessTTL, cfg.JWTRefreshTTL)

	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           routes.New(jwtm),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("gateway listening", "addr", cfg.Addr())
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("serve failed", "err", err)
		os.Exit(1)
	}
}
