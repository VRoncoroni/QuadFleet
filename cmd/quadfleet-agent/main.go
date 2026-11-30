// Command quadfleet-agent runs on every managed host. It provides:
//
//	serve        the mTLS REST agent (default)
//	ssh-wrapper  the SSH forced command used by agent-less hosts
//	internal     the helper executed as the target Linux user (not for humans)
//	check-config validates the configuration file
//	version      prints the version
//
// When invoked as "quadlet-wrapper" (symlink) it behaves like ssh-wrapper.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/version"
)

func main() {
	os.Exit(run(os.Args))
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: quadfleet-agent <command> [flags]

Commands:
  serve         run the mTLS REST agent (default)
  ssh-wrapper   SSH forced command (reads $SSH_ORIGINAL_COMMAND)
  check-config  validate the configuration file
  version       print the version

Run "quadfleet-agent <command> -h" for the flags of a command.
`)
}

func run(args []string) int {
	if filepath.Base(args[0]) == "quadlet-wrapper" {
		return runWrapper(args[1:])
	}
	cmd := "serve"
	rest := args[1:]
	if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		cmd, rest = rest[0], rest[1:]
	}
	switch cmd {
	case "serve":
		return runServe(rest)
	case "ssh-wrapper":
		return runWrapper(rest)
	case "internal":
		return agent.RunInternal(rest, os.Stdout, agent.InternalOptions{})
	case "check-config":
		return runCheck(rest)
	case "version":
		fmt.Println("quadfleet-agent", version.String())
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
	usage()
	return 2
}

func loadConfig(name string, args []string) (*agent.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	path := fs.String("config", agent.DefaultConfigPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return agent.LoadConfig(*path)
}

func runCheck(args []string) int {
	cfg, err := loadConfig("check-config", args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if _, err := agent.ServerTLSConfig(cfg.TLS); err != nil {
		fmt.Fprintln(os.Stderr, "warning: TLS (needed by serve):", err)
	}
	fmt.Printf("configuration OK (%d allowed users, privilege_mode=%s)\n", len(cfg.AllowedUsers), cfg.PrivilegeMode)
	return 0
}

func runServe(args []string) int {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := loadConfig("serve", args)
	if err != nil {
		log.Error("loading configuration", "error", err)
		return 1
	}
	backend, err := agent.NewBackend(cfg, agent.ModeNone)
	if err != nil {
		log.Error("initialising backend", "error", err)
		return 1
	}
	tlsCfg, err := agent.ServerTLSConfig(cfg.TLS)
	if err != nil {
		log.Error("initialising TLS", "error", err)
		return 1
	}
	a := &agent.Agent{Config: cfg, Backend: backend, Log: log}
	srv := a.NewHTTPServer(tlsCfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	log.Info("quadfleet-agent started", "listen", cfg.Listen, "mode", backend.Mode(), "version", version.Version, "allowed_users", cfg.AllowedUsers)
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server stopped", "error", err)
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	log.Info("quadfleet-agent stopped")
	return 0
}

func runWrapper(args []string) int {
	// Logs go to syslog/journal through stderr of sshd; stdout is reserved for JSON.
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cfg, err := loadConfig("ssh-wrapper", args)
	if err != nil {
		fmt.Printf("{\"code\":\"internal\",\"error\":%q}\n", "wrapper configuration: "+err.Error())
		return 1
	}
	backend, err := agent.NewBackend(cfg, agent.ModeSudo)
	if err != nil {
		fmt.Printf("{\"code\":\"internal\",\"error\":%q}\n", err.Error())
		return 1
	}
	a := &agent.Agent{Config: cfg, Backend: backend, Log: log}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return a.RunWrapper(ctx, os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdout)
}
