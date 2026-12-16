package backendclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

// Lock is one backend pool with a positive locked amount, converted from the
// backend's raw units to the engine's fixed-point scale.
type Lock struct {
	UserID string
	Market string
	Asset  string
	Locked fixedpoint.Fixed
}

// FromRawUnits converts a backend raw integer amount to the engine scale.
func FromRawUnits(raw string) (fixedpoint.Fixed, error) {
	d, err := decimal.NewFromString(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("raw amount %q: %w", raw, err)
	}
	return fixedpoint.FromDecimal(d.Shift(-RawUnitScale))
}

// LockedBalances calls GET /internal/balance/locked. It returns an error, never
// an empty result, when the backend cannot answer, so recovery cannot mistake
// an outage for "no locks".
func (c *Client) LockedBalances(ctx context.Context) ([]Lock, error) {
	if !c.Enabled() {
		return nil, fmt.Errorf("backendclient: backend not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/internal/balance/locked", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Engine-Secret", c.secret)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("backendclient /internal/balance/locked: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("backendclient /internal/balance/locked: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var body struct {
		Locks []struct {
			UserID string `json:"userId"`
			Market string `json:"market"`
			Asset  string `json:"asset"`
			Locked string `json:"locked"`
		} `json:"locks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("backendclient /internal/balance/locked: decode: %w", err)
	}
	out := make([]Lock, 0, len(body.Locks))
	for _, l := range body.Locks {
		v, err := FromRawUnits(l.Locked)
		if err != nil {
			return nil, err
		}
		out = append(out, Lock{UserID: l.UserID, Market: l.Market, Asset: l.Asset, Locked: v})
	}
	return out, nil
}

// ReleaseLocks calls POST /internal/balance/release-locks, zeroing the locked
// amount of one pool. Setting a lock to zero twice is the same as once, so it
// is safe to repeat. It is used only by the operator's cancel-account path.
func (c *Client) ReleaseLocks(ctx context.Context, userID, market, asset string) error {
	if !c.Enabled() {
		return fmt.Errorf("backendclient: backend not configured")
	}
	body, err := json.Marshal(balanceReq{UserID: userID, Market: market, Asset: asset})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/balance/release-locks", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient /internal/balance/release-locks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient /internal/balance/release-locks: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}
