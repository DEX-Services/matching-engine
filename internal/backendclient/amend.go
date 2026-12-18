package backendclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrAmendInsufficient = errors.New("insufficient Spot balance for amended order")
	ErrAmendMismatch     = errors.New("Spot reserved balance changed; refresh and retry")
	ErrAmendInvalid      = errors.New("invalid Spot reservation adjustment")
)

func (c *Client) AdjustSpotAmendReservation(ctx context.Context, account, asset, expected, delta, key string) error {
	input, err := json.Marshal(map[string]string{"userId": account, "asset": asset, "expectedLocked": expected, "delta": delta})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/balance/amend-reservation", bytes.NewReader(input))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	req.Header.Set("Idempotency-Key", key)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var output struct {
		Code   string `json:"code"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(res.Body).Decode(&output); err != nil {
		return err
	}
	if res.StatusCode == http.StatusOK && output.Status == "adjusted" {
		return nil
	}
	switch {
	case res.StatusCode == http.StatusConflict && output.Code == "spot_amend_funds":
		return ErrAmendInsufficient
	case res.StatusCode == http.StatusConflict && output.Code == "spot_amend_mismatch":
		return ErrAmendMismatch
	case res.StatusCode == http.StatusBadRequest && output.Code == "spot_amend_invalid":
		return ErrAmendInvalid
	}
	return fmt.Errorf("wallet adjustment outcome unproven (HTTP %d)", res.StatusCode)
}
