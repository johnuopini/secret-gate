package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Polling and timeout constants for the approval flow.
const (
	defaultPollInterval = 5 * time.Second
	defaultPollTimeout  = 15 * time.Minute
)

// --- HTTP proxy client ---

// httpProxyClient implements ProxyClient using HTTP calls to the secret-gate server.
type httpProxyClient struct {
	serverURL   string
	dc          FullDaemonClient
	cacheTTLSec int
	httpClient  *http.Client
}

// NewHTTPProxyClient creates a ProxyClient that talks to the secret-gate server.
func NewHTTPProxyClient(serverURL string, dc FullDaemonClient, cacheTTLSec int) ProxyClient {
	return &httpProxyClient{
		serverURL:   serverURL,
		dc:          dc,
		cacheTTLSec: cacheTTLSec,
		httpClient:  &http.Client{Timeout: 30 * time.Second},
	}
}

// --- Request/Response types for HTTP API ---

type searchPayload struct {
	Query string `json:"query"`
	Limit int    `json:"limit,omitempty"`
}

type searchResponse struct {
	Results []SearchResultItem `json:"results"`
	Query   string             `json:"query"`
}

type fieldsPayload struct {
	SecretName string `json:"secret_name"`
	Vault      string `json:"vault,omitempty"`
}

type fieldsResponse struct {
	SecretName string      `json:"secret_name"`
	VaultName  string      `json:"vault_name"`
	Fields     []FieldInfo `json:"fields"`
}

type requestPayload struct {
	SecretName   string `json:"secret_name"`
	Vault        string `json:"vault,omitempty"`
	Machine      string `json:"machine"`
	Reason       string `json:"reason,omitempty"`
	Session      bool   `json:"session,omitempty"`       // the client can hold an approval window
	SessionToken string `json:"session_token,omitempty"` // the window it already holds
}

type requestResponse struct {
	Token          string `json:"token"`
	StatusURL      string `json:"status_url"`
	ExpiresAt      string `json:"expires_at"`
	Message        string `json:"message"`
	SessionInvalid bool   `json:"session_invalid,omitempty"`
}

type statusResponse struct {
	Status    string `json:"status"`
	Message   string `json:"message"`
	SecretURL string `json:"secret_url,omitempty"`
}

// sessionGrant is the approval window the gate hands over with the secret
// whose approval opened it.
type sessionGrant struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"` // RFC 3339
}

type secretResponse struct {
	Secret  map[string]string `json:"secret"`
	Session *sessionGrant     `json:"session,omitempty"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// --- ProxyClient implementation ---

func (p *httpProxyClient) Search(query string, limit int) ([]SearchResultItem, error) {
	payload := searchPayload{Query: query, Limit: limit}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling search request: %w", err)
	}

	resp, err := p.httpClient.Post(p.serverURL+"/search", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("search request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading search response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp errorResponse
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.Message)
		}
		return nil, fmt.Errorf("search failed with status %d: %s", resp.StatusCode, string(respBody))
	}

	var searchResp searchResponse
	if err := json.Unmarshal(respBody, &searchResp); err != nil {
		return nil, fmt.Errorf("parsing search response: %w", err)
	}

	if searchResp.Results == nil {
		searchResp.Results = []SearchResultItem{}
	}

	return searchResp.Results, nil
}

func (p *httpProxyClient) GetFields(secretName, vault string) (*FieldsResult, error) {
	payload := fieldsPayload{SecretName: secretName, Vault: vault}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling fields request: %w", err)
	}

	resp, err := p.httpClient.Post(p.serverURL+"/fields", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("fields request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading fields response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp errorResponse
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.Message)
		}
		return nil, fmt.Errorf("fields request failed with status %d: %s", resp.StatusCode, string(respBody))
	}

	var fieldsResp fieldsResponse
	if err := json.Unmarshal(respBody, &fieldsResp); err != nil {
		return nil, fmt.Errorf("parsing fields response: %w", err)
	}

	return &FieldsResult{
		SecretName: fieldsResp.SecretName,
		VaultName:  fieldsResp.VaultName,
		Fields:     fieldsResp.Fields,
	}, nil
}

func (p *httpProxyClient) Request(ctx context.Context, secretName, vault, reason string) (*RequestResult, error) {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "mcp-agent"
	}

	payload := requestPayload{
		SecretName: secretName,
		Vault:      vault,
		Machine:    hostname,
		Reason:     reason,
	}

	// The daemon is what holds an approval window, so only ask for one when
	// there is a daemon, and present the window it holds for this gate.
	if p.dc != nil {
		payload.Session = true
		if p.dc.IsRunning() {
			if token, err := p.dc.Session(p.serverURL); err == nil {
				payload.SessionToken = token
			}
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}

	// Step 1: Submit request
	resp, err := p.httpClient.Post(p.serverURL+"/request", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading request response: %w", err)
	}

	if resp.StatusCode != http.StatusAccepted {
		var errResp errorResponse
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.Message)
		}
		return nil, fmt.Errorf("request failed with status %d: %s", resp.StatusCode, string(respBody))
	}

	var reqResp requestResponse
	if err := json.Unmarshal(respBody, &reqResp); err != nil {
		return nil, fmt.Errorf("parsing request response: %w", err)
	}

	// The gate no longer honours the window that was presented: forget it.
	if reqResp.SessionInvalid && p.dc != nil {
		_ = p.dc.ClearSession(p.serverURL, payload.SessionToken)
	}

	// Step 2: Poll for approval with context and deadline. The first look is
	// immediate: a request released under an approval window is already
	// approved.
	ticker := time.NewTicker(defaultPollInterval)
	defer ticker.Stop()
	deadline := time.After(defaultPollTimeout)

	for {
		if status, err := p.checkStatus(reqResp.StatusURL); err == nil {
			switch status.Status {
			case "pending":
			case "approved":
				// Step 3: Retrieve secret and cache it
				return p.retrieveAndCache(status.SecretURL, secretName, vault)
			case "denied":
				return &RequestResult{
					Status:     "denied",
					SecretName: secretName,
					Cached:     false,
					Message:    "Request was denied by the approver.",
				}, nil
			case "expired":
				return &RequestResult{
					Status:     "expired",
					SecretName: secretName,
					Cached:     false,
					Message:    "Request expired before approval.",
				}, nil
			default:
				return nil, fmt.Errorf("unknown status: %s", status.Status)
			}
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return &RequestResult{
				Status:     "timeout",
				SecretName: secretName,
				Cached:     false,
				Message:    "Timed out waiting for approval.",
			}, nil
		case <-ticker.C:
		}
	}
}

func (p *httpProxyClient) checkStatus(url string) (*statusResponse, error) {
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("status check failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading status response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp errorResponse
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.Message)
		}
		return nil, fmt.Errorf("status check failed with status %d", resp.StatusCode)
	}

	var status statusResponse
	if err := json.Unmarshal(respBody, &status); err != nil {
		return nil, fmt.Errorf("parsing status response: %w", err)
	}

	return &status, nil
}

func (p *httpProxyClient) retrieveAndCache(secretURL, secretName, vault string) (*RequestResult, error) {
	resp, err := p.httpClient.Get(secretURL)
	if err != nil {
		return nil, fmt.Errorf("secret retrieval failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading secret response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp errorResponse
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.Message)
		}
		return nil, fmt.Errorf("secret retrieval failed with status %d", resp.StatusCode)
	}

	var secretResp secretResponse
	if err := json.Unmarshal(respBody, &secretResp); err != nil {
		return nil, fmt.Errorf("parsing secret response: %w", err)
	}

	// Build field names list (but NOT values)
	fieldNames := make([]string, 0, len(secretResp.Secret))
	for k := range secretResp.Secret {
		fieldNames = append(fieldNames, k)
	}

	result := &RequestResult{
		Status:          "approved",
		SecretName:      secretName,
		Cached:          true,
		FieldsAvailable: fieldNames,
		Message:         "Secret approved and cached. Use exec_with_secret or ssh_with_secret to use it.",
	}

	// Cache in daemon
	if p.dc != nil {
		if err := p.dc.EnsureRunning(); err != nil {
			result.Message = "Warning: secret approved but daemon failed to start: " + err.Error()
		} else {
			if err := p.dc.Store(secretName, vault, secretResp.Secret, p.cacheTTLSec); err != nil {
				result.Message = "Warning: secret approved but caching failed: " + err.Error()
			}
			if secretResp.Session != nil {
				result.Message += " " + p.keepWindow(*secretResp.Session)
			}
		}
	}

	return result, nil
}

// keepWindow hands the approval window the gate just opened to the daemon and
// returns what to tell the caller about it. The token itself is never part of
// that.
func (p *httpProxyClient) keepWindow(grant sessionGrant) string {
	expiresAt, err := time.Parse(time.RFC3339, grant.ExpiresAt)
	if err != nil {
		return "Warning: the approver opened an approval window but its expiry could not be read, so it was not kept."
	}
	if err := p.dc.SetSession(p.serverURL, grant.Token, expiresAt); err != nil {
		return "Warning: the approver opened an approval window but it could not be kept: " + err.Error()
	}
	return "The approver opened an approval window until " + expiresAt.Local().Format("Mon 2 Jan 15:04 MST") +
		": further requests from this machine are released without a new approval, and each one is reported to the approver."
}
