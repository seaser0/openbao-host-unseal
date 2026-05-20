package baoclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client talks to a local OpenBao/Vault HTTP API. Default address is
// http://127.0.0.1:8200 (the in-pod listener).
type Client struct {
	Addr string
	HTTP *http.Client
}

func New(addr string) *Client {
	return &Client{
		Addr: addr,
		HTTP: &http.Client{Timeout: 10 * time.Second},
	}
}

type SealStatus struct {
	Sealed      bool `json:"sealed"`
	Initialized bool `json:"initialized"`
	N           int  `json:"n"`
	T           int  `json:"t"`
	Progress    int  `json:"progress"`
	Version     string `json:"version"`
}

func (c *Client) SealStatus(ctx context.Context) (*SealStatus, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Addr+"/v1/sys/seal-status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("seal-status: %s: %s", resp.Status, body)
	}
	var s SealStatus
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Unseal submits one unseal-key share. Returns the updated seal status.
// Caller is responsible for looping until sealed=false (or threshold reached).
func (c *Client) Unseal(ctx context.Context, key string) (*SealStatus, error) {
	body, _ := json.Marshal(map[string]string{"key": key})
	req, err := http.NewRequestWithContext(ctx, "PUT", c.Addr+"/v1/sys/unseal", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("unseal: %s: %s", resp.Status, b)
	}
	var s SealStatus
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// WaitForReachable polls seal-status until the API responds 2xx or ctx
// expires. OpenBao takes a few seconds to come up after pod start.
func (c *Client) WaitForReachable(ctx context.Context, every time.Duration) error {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		if _, err := c.SealStatus(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
