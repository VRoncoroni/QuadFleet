// Command quadfleet-server runs the QuadFleet control plane (API, web UI,
// RBAC, audit) and provides administration sub-commands.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/vroncoroni/quadfleet/internal/pki"
	"github.com/vroncoroni/quadfleet/internal/server/auth"
	"github.com/vroncoroni/quadfleet/internal/server/config"
	"github.com/vroncoroni/quadfleet/internal/server/connector"
	"github.com/vroncoroni/quadfleet/internal/server/httpapi"
	"github.com/vroncoroni/quadfleet/internal/server/store"
	"github.com/vroncoroni/quadfleet/internal/version"
	"github.com/vroncoroni/quadfleet/web"
)

const usageText = `Usage: quadfleet-server <command> [flags]

Commands:
  serve                     run the control plane (default)
  user add|passwd|list      manage local web users
  host add|list             register managed hosts
  perm add|list             grant permissions
  pki init|issue            bootstrap the mTLS certificate authority
  version                   print the version

Most commands accept --config (default /etc/quadfleet/server.yaml).
Run "quadfleet-server <command> [sub-command] -h" for details.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "user":
		err = userCmd(args, stdin, stdout)
	case "host":
		err = hostCmd(args, stdout)
	case "perm":
		err = permCmd(args, stdout)
	case "pki":
		err = pkiCmd(args, stdout)
	case "version":
		_, _ = fmt.Fprintln(stdout, "quadfleet-server", version.String())
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usageText)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usageText)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	slog.SetDefault(log)
	st, err := store.Open(cfg.Database)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer func() { _ = st.Close() }()
	if err := bootstrapAdmin(context.Background(), st, log); err != nil {
		return err
	}
	conns, err := connector.NewManager(connector.Config{
		ClientCertFile: cfg.AgentClient.CertFile, ClientKeyFile: cfg.AgentClient.KeyFile, CAFile: cfg.AgentClient.CAFile,
		SSHUser: cfg.SSH.User, SSHKeyFile: cfg.SSH.KeyFile, Timeout: cfg.CommandTimeout,
	})
	if err != nil {
		return err
	}
	opts := httpapi.Options{
		SessionTTL: cfg.SessionTTL, SecureCookies: *cfg.SecureCookies, TrustedProxies: cfg.Trusted(),
		LocalAuth: *cfg.LocalAuth, Static: web.Static(), RequestTimeout: cfg.CommandTimeout,
	}
	if cfg.OIDC.Enabled {
		opts.OIDC = auth.NewOIDC(cfg.OIDC.OIDCConfig)
	}
	srv := httpapi.New(st, conns, log, opts)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.RunMonitor(ctx, cfg.HealthInterval)

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.CommandTimeout + 30*time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if cfg.TLS.CertFile != "" {
			errCh <- httpSrv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()
	log.Info("quadfleet-server started", "listen", cfg.Listen, "tls", cfg.TLS.CertFile != "", "oidc", cfg.OIDC.Enabled, "version", version.Version)
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}
	log.Info("quadfleet-server stopped")
	return nil
}

// bootstrapAdmin creates an "admin" account from QUADFLEET_ADMIN_PASSWORD when
// the database has no user yet (handy for container deployments).
func bootstrapAdmin(ctx context.Context, st *store.Store, log *slog.Logger) error {
	users, err := st.ListUsers(ctx)
	if err != nil || len(users) > 0 {
		return err
	}
	pw := os.Getenv("QUADFLEET_ADMIN_PASSWORD")
	if pw == "" {
		log.Warn("no user exists yet: create one with `quadfleet-server user add --admin` or set QUADFLEET_ADMIN_PASSWORD")
		return nil
	}
	name := os.Getenv("QUADFLEET_ADMIN_USERNAME")
	if name == "" {
		name = "admin"
	}
	if err := httpapi.CreateLocalUser(ctx, st, httpapi.UserRequest{Username: name, Password: &pw, Admin: true}); err != nil {
		return fmt.Errorf("bootstrapping admin: %w", err)
	}
	log.Info("bootstrap administrator created", "username", name)
	return nil
}

func openStore(fs *flag.FlagSet, args []string) (*store.Store, error) {
	cfgPath := fs.String("config", config.DefaultPath, "configuration file")
	dbPath := fs.String("database", "", "database path (overrides the configuration)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	path := *dbPath
	if path == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return nil, err
		}
		path = cfg.Database
	}
	return store.Open(path)
}

func readPassword(stdin io.Reader, fromStdin bool, out io.Writer) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fd := int(os.Stdin.Fd()) // #nosec G115 -- file descriptors fit in int
	if !term.IsTerminal(fd) {
		return "", errors.New("stdin is not a terminal: use --password-stdin")
	}
	_, _ = fmt.Fprint(out, "Password: ")
	a, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	_, _ = fmt.Fprint(out, "Repeat password: ")
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("passwords do not match")
	}
	return string(a), nil
}

func sub(args []string, names ...string) (string, []string, error) {
	if len(args) == 0 {
		return "", nil, fmt.Errorf("missing sub-command (%s)", strings.Join(names, ", "))
	}
	for _, n := range names {
		if args[0] == n {
			return n, args[1:], nil
		}
	}
	return "", nil, fmt.Errorf("unknown sub-command %q (%s)", args[0], strings.Join(names, ", "))
}

func userCmd(args []string, stdin io.Reader, out io.Writer) error {
	name, rest, err := sub(args, "add", "passwd", "list")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("user "+name, flag.ContinueOnError)
	username := fs.String("username", "", "user name")
	display := fs.String("display-name", "", "display name (add)")
	admin := fs.Bool("admin", false, "grant the global admin role (add)")
	pwStdin := fs.Bool("password-stdin", false, "read the password from stdin")
	st, err := openStore(fs, rest)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	switch name {
	case "list":
		users, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			_, _ = fmt.Fprintf(out, "%-24s %-6s disabled=%v\n", u.Username, u.AuthSource, u.Disabled)
		}
		return nil
	case "add":
		pw, err := readPassword(stdin, *pwStdin, out)
		if err != nil {
			return err
		}
		if err := httpapi.CreateLocalUser(ctx, st, httpapi.UserRequest{Username: *username, Password: &pw, DisplayName: display, Admin: *admin}); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "user %q created (admin=%v)\n", *username, *admin)
	case "passwd":
		u, err := st.GetUserByUsername(ctx, *username)
		if err != nil {
			return fmt.Errorf("user %q: %w", *username, err)
		}
		pw, err := readPassword(stdin, *pwStdin, out)
		if err != nil {
			return err
		}
		if u.PasswordHash, err = auth.HashPassword(pw); err != nil {
			return err
		}
		if err := st.UpdateUser(ctx, u); err != nil {
			return err
		}
		_ = st.DeleteUserSessions(ctx, u.ID)
		_, _ = fmt.Fprintf(out, "password of %q updated\n", *username)
	}
	return nil
}

func hostCmd(args []string, out io.Writer) error {
	name, rest, err := sub(args, "add", "list")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("host "+name, flag.ContinueOnError)
	h := store.Host{}
	fs.StringVar(&h.Name, "name", "", "logical host name")
	fs.StringVar(&h.Address, "address", "", "host[:port]")
	fs.StringVar(&h.ConnectorType, "connector", store.ConnectorAgent, "agent_mtls or ssh")
	fs.StringVar(&h.TLSServerName, "tls-server-name", "", "expected agent certificate name")
	fs.StringVar(&h.TLSCertRef, "tls-ca", "", "CA bundle for this agent (defaults to agent_client.ca_file)")
	fs.StringVar(&h.SSHUser, "ssh-user", "", "SSH account (default from configuration)")
	fs.StringVar(&h.SSHKeyRef, "ssh-key", "", "SSH private key (default from configuration)")
	hostKeyFile := fs.String("ssh-host-key-file", "", "file holding the pinned SSH host public key")
	st, err := openStore(fs, rest)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if name == "list" {
		hosts, err := st.ListHosts(ctx)
		if err != nil {
			return err
		}
		for _, x := range hosts {
			_, _ = fmt.Fprintf(out, "%-24s %-11s %-36s %s\n", x.Name, x.ConnectorType, x.Address, x.Status)
		}
		return nil
	}
	if *hostKeyFile != "" {
		b, err := os.ReadFile(*hostKeyFile) //nolint:gosec // path given by the operator on the command line
		if err != nil {
			return err
		}
		h.SSHHostKey = strings.TrimSpace(string(b))
	}
	if h.ConnectorType == store.ConnectorSSH {
		if _, err := connector.ParseHostKey(h.SSHHostKey); err != nil {
			return err
		}
	}
	if err := st.CreateHost(ctx, &h); err != nil {
		return fmt.Errorf("host %q: %w", h.Name, err)
	}
	_, _ = fmt.Fprintf(out, "host %q registered (%s)\n", h.Name, h.ConnectorType)
	return nil
}

func permCmd(args []string, out io.Writer) error {
	name, rest, err := sub(args, "add", "list")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("perm "+name, flag.ContinueOnError)
	var p httpapi.PermissionRequest
	fs.StringVar(&p.Username, "username", "", "web user")
	fs.StringVar(&p.OIDCGroup, "group", "", "OIDC group")
	fs.StringVar(&p.Host, "host", "*", "host name or *")
	fs.StringVar(&p.LinuxUser, "linux-user", "*", "Linux account or *")
	fs.StringVar(&p.UnitPattern, "units", "*", "unit glob pattern")
	fs.StringVar(&p.Role, "role", "viewer", "viewer, operator or admin")
	st, err := openStore(fs, rest)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if name == "list" {
		perms, err := st.ListPermissions(ctx)
		if err != nil {
			return err
		}
		for _, x := range perms {
			subject := "user:" + x.Username
			if x.OIDCGroup != "" {
				subject = "group:" + x.OIDCGroup
			}
			_, _ = fmt.Fprintf(out, "%-4d %-28s host=%-16s linux_user=%-12s units=%-16s %s\n", x.ID, subject, x.HostName, x.LinuxUser, x.UnitPattern, x.Role)
		}
		return nil
	}
	perm, err := httpapi.BuildPermission(ctx, st, p)
	if err != nil {
		return err
	}
	if err := st.CreatePermission(ctx, perm); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "permission %d created\n", perm.ID)
	return nil
}

func pkiCmd(args []string, out io.Writer) error {
	name, rest, err := sub(args, "init", "issue")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("pki "+name, flag.ContinueOnError)
	dir := fs.String("dir", "/etc/quadfleet/pki", "PKI directory")
	cn := fs.String("name", "", "certificate common name (issue)")
	hosts := fs.String("hosts", "", "comma separated DNS names / IPs (agent certificates)")
	client := fs.Bool("client", false, "issue a client certificate (control plane) instead of a server one (agent)")
	years := fs.Int("years", 0, "validity in years (default: CA 10, leaf 2)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	validity := func(def int) time.Duration {
		y := *years
		if y <= 0 {
			y = def
		}
		return time.Duration(y) * 365 * 24 * time.Hour
	}
	if name == "init" {
		if _, err := pki.InitCA(*dir, "QuadFleet CA", validity(10)); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "CA created in %s (keep ca.key secret and offline if possible)\n", *dir)
		return nil
	}
	if *cn == "" {
		return errors.New("--name is required")
	}
	ca, err := pki.LoadCA(*dir)
	if err != nil {
		return err
	}
	usage := pki.ServerAuth
	var sans []string
	if *client {
		usage = pki.ClientAuth
	} else {
		sans = []string{*cn}
		for _, h := range strings.Split(*hosts, ",") {
			if h = strings.TrimSpace(h); h != "" && h != *cn {
				sans = append(sans, h)
			}
		}
	}
	crt, key, err := ca.Issue(*dir, *cn, sans, usage, validity(2))
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "issued %s and %s\n", crt, key)
	return nil
}
