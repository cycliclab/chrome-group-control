package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	protocolVersionHeader = "X-CGC-Protocol-Version"
	protocolVersionValue  = "1"
	devRoleHeader         = "X-CGC-Role"
	devActorIDHeader      = "X-CGC-Actor-ID"
	devWorkerRoleValue    = "worker"

	defaultHTTPTimeout = 30 * time.Second
	maxErrorBodyBytes  = 4096
)


// ErrConflict is returned (via errors.Is) when the Control Plane responds with HTTP 409.
var ErrConflict = errors.New("client: HTTP 409 conflict")

// HTTPError represents a non-2xx HTTP response from the Control Plane.
type HTTPError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("client: %s %s returned HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func (e *HTTPError) Unwrap() error {
	if e.StatusCode == http.StatusConflict {
		return ErrConflict
	}
	return nil
}

// Config configures the outbound Control Plane worker client.
type Config struct {
	BaseURL          string
	NodeID           string
	Hostname         string
	TailscaleTag     string
	Role             string
	HolderID         string
	Width            int
	Height           int
	GroupName        string
	LeaseDurationSec int
	HTTPClient       *http.Client
	DevAuthHeaders   bool
}

// Lease represents the active node lease returned by the Control Plane.
type Lease struct {
	NodeID           string    `json:"node_id"`
	HolderID         string    `json:"holder_id"`
	FenceToken       int64     `json:"fence_token"`
	RenewTime        time.Time `json:"renew_time"`
	LeaseDurationSec int       `json:"lease_duration_sec"`
}

// Task represents a task assigned to this node in a lease response.
type Task struct {
	ID             string          `json:"id"`
	NodeID         string          `json:"node_id"`
	BatchID        string          `json:"batch_id"`
	FenceToken     int64           `json:"fence_token"`
	State          string          `json:"state"`
	Action         json.RawMessage `json:"action"`
	CompletionSpec json.RawMessage `json:"completion_spec"`
}

// NodeConfig carries server-managed directory overrides returned on lease renewal.
type NodeConfig struct {
	ChromeProfileDir    string   `json:"chrome_profile_dir"`
	ChromeDownloadDir   string   `json:"chrome_download_dir"`
	AllowedRootPrefixes []string `json:"allowed_root_prefixes"`
}

// LeaseResponse is returned by POST /api/v1/worker/nodes/{id}/lease.
type LeaseResponse struct {
	Lease      Lease       `json:"lease"`
	Tasks      []Task      `json:"tasks"`
	NodeConfig *NodeConfig `json:"node_config,omitempty"`
}

// ArtifactGrant is returned by POST /api/v1/worker/tasks/{id}/artifact-grant.
type ArtifactGrant struct {
	UploadURL string    `json:"upload_url"`
	Method    string    `json:"method"`
	Filename  string    `json:"filename"`
	ExpiresAt time.Time `json:"expires_at"`
}

// UploadedArtifact summarizes a file uploaded via UploadArtifactFile.
type UploadedArtifact struct {
	Filename  string
	SHA256    string
	SizeBytes int64
}

type leaseRequest struct {
	Hostname         string `json:"hostname"`
	TailscaleTag     string `json:"tailscale_tag"`
	Role             string `json:"role"`
	Width            int    `json:"width"`
	Height           int    `json:"height"`
	GroupName        string `json:"group_name"`
	HolderID         string `json:"holder_id"`
	LeaseDurationSec int    `json:"lease_duration_sec"`
	MaxClaim         int    `json:"max_claim"`
}

type progressRequest struct {
	FenceToken int64  `json:"fence_token"`
	State      string `json:"state"`
}

type resultRequest struct {
	FenceToken   int64  `json:"fence_token"`
	State        string `json:"state"`
	Result       any    `json:"result"`
	ErrorMessage string `json:"error_message"`
}

type artifactGrantRequest struct {
	Filename   string `json:"filename"`
	FenceToken int64  `json:"fence_token"`
}

// Client is an outbound HTTP worker client for the Control Plane API.
type Client struct {
	cfg        Config
	baseURL    string
	httpClient *http.Client
}

// NewClient constructs a Control Plane worker Client from cfg.
func NewClient(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil {
		return nil, fmt.Errorf("client: parse base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("client: base URL scheme must be http or https, got %q", u.Scheme)
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("client: node ID is required")
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}

	return &Client{
		cfg:        cfg,
		baseURL:    strings.TrimRight(u.String(), "/"),
		httpClient: hc,
	}, nil
}

// NewMTLSHTTPClient creates an *http.Client configured with TLS 1.3 mutual TLS.
func NewMTLSHTTPClient(certFile, keyFile, caFile string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("client: load client key pair: %w", err)
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("client: read CA file: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client: failed to parse CA certificate PEM")
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
	}

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.TLSClientConfig = tlsCfg

	return &http.Client{
		Transport: transport,
		Timeout:   defaultHTTPTimeout,
	}, nil
}

func (c *Client) applyHeaders(req *http.Request) {
	req.Header.Set(protocolVersionHeader, protocolVersionValue)
	if c.cfg.DevAuthHeaders {
		req.Header.Set(devRoleHeader, devWorkerRoleValue)
		req.Header.Set(devActorIDHeader, c.cfg.NodeID)
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("client: marshal request for %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("client: build request %s %s: %w", method, path, err)
	}
	c.applyHeaders(req)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if respBody != nil {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("client: %s %s: %w", method, path, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return &HTTPError{
			StatusCode: resp.StatusCode,
			Method:     method,
			Path:       path,
			Body:       strings.TrimSpace(string(snippet)),
		}
	}

	if respBody != nil {
		if err := json.NewDecoder(resp.Body).Decode(respBody); err != nil {
			return fmt.Errorf("client: decode response for %s %s: %w", method, path, err)
		}
	}
	return nil
}

// RenewLease posts a heartbeat/lease renewal to POST /api/v1/worker/nodes/{id}/lease.
func (c *Client) RenewLease(ctx context.Context) (*LeaseResponse, error) {
	return c.RenewLeaseWithOptions(ctx, 1)
}

// RenewLeaseWithOptions posts a heartbeat/lease renewal with explicit max_claim backpressure.
func (c *Client) RenewLeaseWithOptions(ctx context.Context, maxClaim int) (*LeaseResponse, error) {
	if maxClaim < 0 {
		maxClaim = 0
	}
	path := fmt.Sprintf("/api/v1/worker/nodes/%s/lease", url.PathEscape(c.cfg.NodeID))
	req := leaseRequest{
		Hostname:         c.cfg.Hostname,
		TailscaleTag:     c.cfg.TailscaleTag,
		Role:             c.cfg.Role,
		Width:            c.cfg.Width,
		Height:           c.cfg.Height,
		GroupName:        c.cfg.GroupName,
		HolderID:         c.cfg.HolderID,
		LeaseDurationSec: c.cfg.LeaseDurationSec,
		MaxClaim:         maxClaim,
	}
	var resp LeaseResponse
	if err := c.doJSON(ctx, http.MethodPost, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// UploadFrameWebP uploads raw WebP frame bytes to PUT /api/v1/worker/nodes/{id}/frame.
func (c *Client) UploadFrameWebP(ctx context.Context, frame []byte) error {
	path := fmt.Sprintf("/api/v1/worker/nodes/%s/frame", url.PathEscape(c.cfg.NodeID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+path, bytes.NewReader(frame))
	if err != nil {
		return fmt.Errorf("client: build frame upload request: %w", err)
	}
	c.applyHeaders(req)
	req.Header.Set("Content-Type", "image/webp")
	req.ContentLength = int64(len(frame))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("client: upload frame: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return fmt.Errorf("client: upload frame returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

// ReportProgress sends task state ("running" or "verifying") to POST /api/v1/worker/tasks/{id}/progress.
func (c *Client) ReportProgress(ctx context.Context, taskID string, fenceToken int64, state string) error {
	if strings.TrimSpace(taskID) == "" {
		return errors.New("client: task ID is required")
	}
	path := fmt.Sprintf("/api/v1/worker/tasks/%s/progress", url.PathEscape(taskID))
	return c.doJSON(ctx, http.MethodPost, path, progressRequest{
		FenceToken: fenceToken,
		State:      state,
	}, nil)
}

// ReportResult sends terminal task state ("completed", "failed", or "expired") to POST /api/v1/worker/tasks/{id}/result.
func (c *Client) ReportResult(ctx context.Context, taskID string, fenceToken int64, state string, result any, errorMessage string) error {
	if strings.TrimSpace(taskID) == "" {
		return errors.New("client: task ID is required")
	}
	path := fmt.Sprintf("/api/v1/worker/tasks/%s/result", url.PathEscape(taskID))
	return c.doJSON(ctx, http.MethodPost, path, resultRequest{
		FenceToken:   fenceToken,
		State:        state,
		Result:       result,
		ErrorMessage: errorMessage,
	}, nil)
}

// RequestArtifactGrant requests a short-lived upload URL via POST /api/v1/worker/tasks/{id}/artifact-grant.
func (c *Client) RequestArtifactGrant(ctx context.Context, taskID string, fenceToken int64, filename string) (*ArtifactGrant, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("client: task ID is required")
	}
	if strings.TrimSpace(filename) == "" {
		return nil, errors.New("client: filename is required")
	}
	path := fmt.Sprintf("/api/v1/worker/tasks/%s/artifact-grant", url.PathEscape(taskID))
	var grant ArtifactGrant
	if err := c.doJSON(ctx, http.MethodPost, path, artifactGrantRequest{
		Filename:   filename,
		FenceToken: fenceToken,
	}, &grant); err != nil {
		return nil, err
	}
	return &grant, nil
}

func normalizeOriginHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}

func isSameOrigin(baseRaw, targetRaw string) bool {
	baseU, err := url.Parse(baseRaw)
	if err != nil || baseU.Scheme == "" || baseU.Host == "" {
		return false
	}
	targetU, err := url.Parse(targetRaw)
	if err != nil {
		return false
	}
	resolved := baseU.ResolveReference(targetU)
	return strings.EqualFold(baseU.Scheme, resolved.Scheme) &&
		normalizeOriginHost(baseU) == normalizeOriginHost(resolved)
}

// UploadArtifactFile requests an upload grant for filePath and streams the file
// bytes via HTTP PUT to the granted upload_url, returning the verified digest.
func (c *Client) UploadArtifactFile(ctx context.Context, taskID string, fenceToken int64, filePath string) (UploadedArtifact, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return UploadedArtifact{}, fmt.Errorf("client: lstat artifact %q: %w", filePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return UploadedArtifact{}, fmt.Errorf("client: artifact %q is not a regular file", filePath)
	}

	filename := filepath.Base(filePath)
	grant, err := c.RequestArtifactGrant(ctx, taskID, fenceToken, filename)
	if err != nil {
		return UploadedArtifact{}, err
	}

	f, err := os.Open(filePath)
	if err != nil {
		return UploadedArtifact{}, fmt.Errorf("client: open artifact %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return UploadedArtifact{}, fmt.Errorf("client: fstat artifact %q: %w", filePath, err)
	}
	if !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return UploadedArtifact{}, fmt.Errorf("client: artifact %q changed during open", filePath)
	}

	hasher := sha256.New()
	reader := io.TeeReader(f, hasher)

	method := grant.Method
	if method == "" {
		method = http.MethodPut
	}
	req, err := http.NewRequestWithContext(ctx, method, grant.UploadURL, reader)
	if err != nil {
		return UploadedArtifact{}, fmt.Errorf("client: build artifact PUT request: %w", err)
	}
	if isSameOrigin(c.baseURL, grant.UploadURL) {
		c.applyHeaders(req)
	} else {
		req.Header.Del("Authorization")
		req.Header.Del(devRoleHeader)
		req.Header.Del(devActorIDHeader)
		req.Header.Del(protocolVersionHeader)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = finfo.Size()

	uploadClient := *c.httpClient
	uploadClient.CheckRedirect = func(redirectReq *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("client: stopped after 10 redirects")
		}
		if !isSameOrigin(c.baseURL, redirectReq.URL.String()) {
			redirectReq.Header.Del("Authorization")
			redirectReq.Header.Del(devRoleHeader)
			redirectReq.Header.Del(devActorIDHeader)
			redirectReq.Header.Del(protocolVersionHeader)
		}
		return nil
	}

	resp, err := uploadClient.Do(req)
	if err != nil {
		return UploadedArtifact{}, fmt.Errorf("client: upload artifact %q: %w", filename, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return UploadedArtifact{}, fmt.Errorf("client: artifact upload returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	return UploadedArtifact{
		Filename:  grant.Filename,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes: finfo.Size(),
	}, nil
}
