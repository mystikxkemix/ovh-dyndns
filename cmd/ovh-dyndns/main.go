// Command ovh-dyndns keeps OVH DynHost records pointed to the public IPv4 of
// the network it runs in, with a small web page and a JSON API.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mystikxkemix/ovh-dyndns/internal/api"
	"github.com/mystikxkemix/ovh-dyndns/internal/ovh"
	"github.com/mystikxkemix/ovh-dyndns/internal/publicip"
	"github.com/mystikxkemix/ovh-dyndns/internal/store"
	"github.com/mystikxkemix/ovh-dyndns/internal/syncer"
)

// version is set at build time: -ldflags "-X main.version=2.3".
var version = "dev"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	port := env("PORT", "8080")
	dataDir := env("DATA_DIR", "/data")
	userAgent := "ovh-dyndns/" + version

	st, err := store.Open(filepath.Join(dataDir, "config.json"))
	if err != nil {
		return err
	}
	// Fail at start, with the fix in the message, rather than losing every
	// change later when the data folder belongs to another user.
	if err := st.Update(func(*store.Data) error { return nil }); err != nil {
		return fmt.Errorf("cannot write in %s (run: sudo chown -R 65532 <host folder>): %w", dataDir, err)
	}
	sy := syncer.New(st, publicip.New(userAgent), ovh.New(os.Getenv("OVH_ENDPOINT"), userAgent), log)
	srv := &api.Server{Store: st, Syncer: sy, Token: os.Getenv("API_TOKEN"), Version: version}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sy.Run(ctx)

	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
	}()
	log.Info("listening", "port", port, "data", dataDir, "version", version, "auth", srv.Token != "")
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
