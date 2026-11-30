package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
)

// Handler returns the agent REST API.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, a.Health())
	})
	mux.HandleFunc("GET /api/v1/users", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, a.Users())
	})
	handle := func(pattern string, build func(r *http.Request) (Request, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			req, err := build(r)
			if err != nil {
				writeError(w, err)
				return
			}
			res, err := a.Handle(r.Context(), req)
			if err != nil {
				writeError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(res)
		})
	}
	simple := func(op string) func(r *http.Request) (Request, error) {
		return func(r *http.Request) (Request, error) {
			return Request{Op: op, User: r.PathValue("user"), Unit: r.PathValue("unit")}, nil
		}
	}
	handle("GET /api/v1/users/{user}/units", simple(OpUnits))
	handle("GET /api/v1/users/{user}/units/{unit}", simple(OpUnit))
	handle("GET /api/v1/users/{user}/units/{unit}/config", simple(OpConfig))
	handle("GET /api/v1/users/{user}/units/{unit}/inspect", simple(OpInspect))
	handle("GET /api/v1/users/{user}/units/{unit}/logs", func(r *http.Request) (Request, error) {
		q := r.URL.Query()
		lines := 100
		if v := q.Get("lines"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return Request{}, api.Errorf(api.CodeInvalidArgument, "invalid lines %q", v)
			}
			lines = n
		}
		return Request{Op: OpLogs, User: r.PathValue("user"), Unit: r.PathValue("unit"),
			Logs: api.LogQuery{Lines: lines, Since: q.Get("since"), Priority: q.Get("priority")}}, nil
	})
	handle("POST /api/v1/users/{user}/units/{unit}/action", func(r *http.Request) (Request, error) {
		var body api.ActionRequest
		if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4096)).Decode(&body); err != nil {
			return Request{}, api.Errorf(api.CodeInvalidArgument, "invalid JSON body: %v", err)
		}
		return Request{Op: OpAction, User: r.PathValue("user"), Unit: r.PathValue("unit"), Action: body.Action}, nil
	})
	handle("POST /api/v1/users/{user}/daemon-reload", simple(OpDaemonReload))
	return a.authorizeClient(mux)
}

// authorizeClient checks the peer certificate names when an allow list is set.
func (a *Agent) authorizeClient(next http.Handler) http.Handler {
	allowed := a.Config.TLS.AllowedClientNames
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allowed) > 0 {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !certNameAllowed(r.TLS.PeerCertificates[0], allowed) {
				writeError(w, api.Errorf(api.CodeForbidden, "client certificate not allowed"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func certNameAllowed(c *x509.Certificate, allowed []string) bool {
	if slices.Contains(allowed, c.Subject.CommonName) {
		return true
	}
	for _, n := range c.DNSNames {
		if slices.Contains(allowed, n) {
			return true
		}
	}
	return false
}

// ServerTLSConfig builds the mTLS configuration: TLS 1.3 only and client
// certificates signed by the configured CA are mandatory.
func ServerTLSConfig(c TLSConfig) (*tls.Config, error) {
	if c.CertFile == "" || c.KeyFile == "" || c.ClientCAFile == "" {
		return nil, errors.New("tls.cert_file, tls.key_file and tls.client_ca_file are required")
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading agent certificate: %w", err)
	}
	caPEM, err := os.ReadFile(c.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("reading client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client CA file contains no certificate")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// NewHTTPServer returns the configured HTTPS server.
func (a *Agent) NewHTTPServer(tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              a.Config.Listen,
		Handler:           a.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      a.Config.CommandTimeout + 30*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	e := api.AsError(err)
	writeJSON(w, api.HTTPStatus(e.Code), e)
}
