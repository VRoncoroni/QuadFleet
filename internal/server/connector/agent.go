package connector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
)

// AgentConnector calls the REST API of a quadfleet-agent over mTLS.
type AgentConnector struct {
	base   string
	client *http.Client
}

func newAgentConnector(base string, tlsCfg *tls.Config, timeout time.Duration) *AgentConnector {
	return &AgentConnector{
		base: strings.TrimRight(base, "/"),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}
}

// Health implements Connector.
func (a *AgentConnector) Health(ctx context.Context) (*api.Health, error) {
	var h api.Health
	return &h, a.call(ctx, http.MethodGet, "/api/v1/health", nil, &h)
}

// Do implements Connector.
func (a *AgentConnector) Do(ctx context.Context, r agent.Request, out any) error {
	if err := r.Validate(); err != nil {
		return err
	}
	u := "/api/v1/users/" + url.PathEscape(r.User)
	unit := u + "/units/" + url.PathEscape(r.Unit)
	switch r.Op {
	case agent.OpUnits:
		return a.call(ctx, http.MethodGet, u+"/units", nil, out)
	case agent.OpUnit:
		return a.call(ctx, http.MethodGet, unit, nil, out)
	case agent.OpConfig, agent.OpInspect:
		return a.call(ctx, http.MethodGet, unit+"/"+r.Op, nil, out)
	case agent.OpLogs:
		q := url.Values{"lines": {strconv.Itoa(r.Logs.Lines)}}
		if r.Logs.Since != "" {
			q.Set("since", r.Logs.Since)
		}
		if r.Logs.Priority != "" {
			q.Set("priority", r.Logs.Priority)
		}
		return a.call(ctx, http.MethodGet, unit+"/logs?"+q.Encode(), nil, out)
	case agent.OpAction:
		return a.call(ctx, http.MethodPost, unit+"/action", api.ActionRequest{Action: r.Action}, out)
	case agent.OpDaemonReload:
		return a.call(ctx, http.MethodPost, u+"/daemon-reload", nil, out)
	}
	return api.Errorf(api.CodeInvalidArgument, "unsupported operation %q", r.Op)
}

func (a *AgentConnector) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return api.Errorf(api.CodeUnavailable, "agent unreachable: %v", unwrapURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return api.Errorf(api.CodeUnavailable, "reading agent response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e api.Error
		if json.Unmarshal(data, &e) == nil && e.Code != "" {
			return &e
		}
		return api.Errorf(api.CodeFromHTTPStatus(resp.StatusCode), "agent returned HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return api.Errorf(api.CodeUnavailable, "decoding agent response: %v", err)
	}
	return nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
