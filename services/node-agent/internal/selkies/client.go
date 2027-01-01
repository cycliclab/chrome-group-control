package selkies

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout = 15 * time.Second
	defaultBezierSteps = 12
	maxFrameBytes      = 20 << 20 // 20 MiB hard cap for single-frame reads
	maxErrorBodyBytes  = 4096
)

var (
	// ErrNonLoopbackAddress is returned when a Selkies base URL does not point to a loopback host.
	ErrNonLoopbackAddress = errors.New("selkies: base URL must use a loopback host (127.0.0.1, localhost, or ::1)")
	// ErrInvalidScheme is returned when a Selkies base URL does not use http or https.
	ErrInvalidScheme = errors.New("selkies: base URL scheme must be http or https")
	// ErrInvalidViewport is returned when viewport dimensions are non-positive.
	ErrInvalidViewport = errors.New("selkies: viewport width and height must be positive")
)

// Point represents a normalized coordinate in [0.0, 1.0].
type Point struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// Client is a loopback-only HTTP client for the local Selkies instance.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// NewClient constructs a Selkies loopback client.
// baseURL MUST use host 127.0.0.1, localhost, or ::1; any other host returns ErrNonLoopbackAddress.
func NewClient(baseURL, token string, httpClient *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("selkies: parse base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: got %q", ErrInvalidScheme, u.Scheme)
	}
	if !isStrictLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("%w: got %q", ErrNonLoopbackAddress, u.Hostname())
	}

	hc := httpClient
	if hc == nil {
		hc = &http.Client{
			Timeout: defaultHTTPTimeout,
			CheckRedirect: func(req *http.Request, _ []*http.Request) error {
				if !isStrictLoopbackHost(req.URL.Hostname()) {
					return ErrNonLoopbackAddress
				}
				return http.ErrUseLastResponse
			},
		}
	}

	return &Client{
		baseURL:    strings.TrimRight(u.String(), "/"),
		token:      token,
		httpClient: hc,
	}, nil
}

func isStrictLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampPoint(p Point) Point {
	return Point{X: clamp01(p.X), Y: clamp01(p.Y)}
}

// GenerateBezierPath generates a smooth cubic Bezier path between normalized
// points from and to in [0.0, 1.0]. Control points are offset perpendicular
// to the segment with subtle randomized curvature so motion is never linear-only.
func GenerateBezierPath(from, to Point, steps int) []Point {
	p0 := clampPoint(from)
	p3 := clampPoint(to)

	if steps <= 0 {
		steps = defaultBezierSteps
	} else if steps < 2 {
		steps = 2
	}

	dx := p3.X - p0.X
	dy := p3.Y - p0.Y
	dist := math.Hypot(dx, dy)

	path := make([]Point, steps+1)
	if dist < 1e-6 {
		for i := range path {
			path[i] = p3
		}
		return path
	}

	nx := -dy / dist
	ny := dx / dist

	sign := 1.0
	if rand.IntN(2) == 0 {
		sign = -1.0
	}
	amp1 := dist * (0.08 + rand.Float64()*0.14) * sign
	amp2 := dist * (0.04 + rand.Float64()*0.10) * (-sign)

	p1 := clampPoint(Point{
		X: p0.X + dx*0.33 + nx*amp1,
		Y: p0.Y + dy*0.33 + ny*amp1,
	})
	p2 := clampPoint(Point{
		X: p0.X + dx*0.66 + nx*amp2,
		Y: p0.Y + dy*0.66 + ny*amp2,
	})

	for i := 0; i <= steps; i++ {
		t := float64(i) / float64(steps)
		u := 1.0 - t
		tt := t * t
		uu := u * u
		uuu := uu * u
		ttt := tt * t

		path[i] = clampPoint(Point{
			X: uuu*p0.X + 3*uu*t*p1.X + 3*u*tt*p2.X + ttt*p3.X,
			Y: uuu*p0.Y + 3*uu*t*p1.Y + 3*u*tt*p2.Y + ttt*p3.Y,
		})
	}
	path[0] = p0
	path[steps] = p3
	return path
}

func (c *Client) setAuthHeader(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

// ExecuteComputerUse sends an action payload to POST /api/computer-use.
func (c *Client) ExecuteComputerUse(ctx context.Context, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("selkies: marshal computer-use payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/computer-use", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("selkies: build computer-use request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuthHeader(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("selkies: execute computer-use: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return fmt.Errorf("selkies: computer-use returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

func toPixelCoord(norm float64, dim int) int {
	px := int(math.Round(clamp01(norm) * float64(dim-1)))
	if px < 0 {
		return 0
	}
	if px >= dim {
		return dim - 1
	}
	return px
}

// MouseMove moves the pointer along a cubic Bezier path without clicking.
func (c *Client) MouseMove(ctx context.Context, from, to Point, viewportW, viewportH int, steps int) error {
	if viewportW <= 0 || viewportH <= 0 {
		return ErrInvalidViewport
	}
	path := GenerateBezierPath(from, to, steps)
	for _, pt := range path {
		if err := ctx.Err(); err != nil {
			return err
		}
		x := toPixelCoord(pt.X, viewportW)
		y := toPixelCoord(pt.Y, viewportH)
		if err := c.ExecuteComputerUse(ctx, map[string]any{
			"action": "mouse_move",
			"x":      x,
			"y":      y,
		}); err != nil {
			return fmt.Errorf("selkies: move step (%d,%d): %w", x, y, err)
		}
	}
	return nil
}

// MouseDown presses a mouse button at normalized or pixel coordinates.
func (c *Client) MouseDown(ctx context.Context, button string, pt Point, viewportW, viewportH int) error {
	if viewportW <= 0 || viewportH <= 0 {
		return ErrInvalidViewport
	}
	btn := strings.TrimSpace(button)
	if btn == "" {
		btn = "left"
	}
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action": "mouse_down",
		"button": btn,
		"x":      toPixelCoord(pt.X, viewportW),
		"y":      toPixelCoord(pt.Y, viewportH),
	})
}

// MouseUp releases a mouse button at normalized or pixel coordinates.
func (c *Client) MouseUp(ctx context.Context, button string, pt Point, viewportW, viewportH int) error {
	if viewportW <= 0 || viewportH <= 0 {
		return ErrInvalidViewport
	}
	btn := strings.TrimSpace(button)
	if btn == "" {
		btn = "left"
	}
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action": "mouse_up",
		"button": btn,
		"x":      toPixelCoord(pt.X, viewportW),
		"y":      toPixelCoord(pt.Y, viewportH),
	})
}

// Scroll emits a mouse wheel scroll event at the target point.
func (c *Client) Scroll(ctx context.Context, pt Point, viewportW, viewportH, deltaX, deltaY int) error {
	if viewportW <= 0 || viewportH <= 0 {
		return ErrInvalidViewport
	}
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action":  "scroll",
		"x":       toPixelCoord(pt.X, viewportW),
		"y":       toPixelCoord(pt.Y, viewportH),
		"delta_x": deltaX,
		"delta_y": deltaY,
	})
}

// KeyDown presses a key/keysym.
func (c *Client) KeyDown(ctx context.Context, key string) error {
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action": "key_down",
		"key":    strings.TrimSpace(key),
	})
}

// KeyUp releases a key/keysym.
func (c *Client) KeyUp(ctx context.Context, key string) error {
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action": "key_up",
		"key":    strings.TrimSpace(key),
	})
}

// SendText types a text string via Selkies computer-use.
func (c *Client) SendText(ctx context.Context, text string) error {
	return c.ExecuteComputerUse(ctx, map[string]any{
		"action": "type",
		"text":   text,
	})
}

// MoveAndClick moves the pointer along a cubic Bezier path and performs a left click.
func (c *Client) MoveAndClick(ctx context.Context, from, to Point, viewportW, viewportH int, steps int) error {
	if viewportW <= 0 || viewportH <= 0 {
		return ErrInvalidViewport
	}

	path := GenerateBezierPath(from, to, steps)
	for _, pt := range path {
		if err := ctx.Err(); err != nil {
			return err
		}
		x := toPixelCoord(pt.X, viewportW)
		y := toPixelCoord(pt.Y, viewportH)
		if err := c.ExecuteComputerUse(ctx, map[string]any{
			"action": "mouse_move",
			"x":      x,
			"y":      y,
		}); err != nil {
			return fmt.Errorf("selkies: move step (%d,%d): %w", x, y, err)
		}
	}

	endX := toPixelCoord(to.X, viewportW)
	endY := toPixelCoord(to.Y, viewportH)
	if err := c.ExecuteComputerUse(ctx, map[string]any{
		"action": "left_click",
		"x":      endX,
		"y":      endY,
	}); err != nil {
		return fmt.Errorf("selkies: left_click (%d,%d): %w", endX, endY, err)
	}
	return nil
}

// ReleaseInputs emits explicit key_up and mouse_up events for all supplied modifiers and buttons.
// Signature is compatible with deadman.ReleaseFunc.
func (c *Client) ReleaseInputs(ctx context.Context, modifiers []string, buttons []string) error {
	var errs []error
	for _, mod := range modifiers {
		m := strings.TrimSpace(mod)
		if m == "" {
			continue
		}
		if err := c.ExecuteComputerUse(ctx, map[string]any{
			"action": "key_up",
			"key":    m,
		}); err != nil {
			errs = append(errs, fmt.Errorf("key_up %q: %w", m, err))
		}
	}
	for _, btn := range buttons {
		b := strings.TrimSpace(btn)
		if b == "" {
			continue
		}
		if err := c.ExecuteComputerUse(ctx, map[string]any{
			"action": "mouse_up",
			"button": b,
		}); err != nil {
			errs = append(errs, fmt.Errorf("mouse_up %q: %w", b, err))
		}
	}
	return errors.Join(errs...)
}

// CaptureSingleFrameWebP retrieves a single on-demand WebP frame from GET /api/frame?format=webp.
func (c *Client) CaptureSingleFrameWebP(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/frame?format=webp", nil)
	if err != nil {
		return nil, fmt.Errorf("selkies: build frame request: %w", err)
	}
	req.Header.Set("Accept", "image/webp")
	c.setAuthHeader(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("selkies: capture frame: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("selkies: capture frame returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFrameBytes+1))
	if err != nil {
		return nil, fmt.Errorf("selkies: read frame body: %w", err)
	}
	if len(data) > maxFrameBytes {
		return nil, fmt.Errorf("selkies: frame exceeds maximum size of %d bytes", maxFrameBytes)
	}
	return data, nil
}
