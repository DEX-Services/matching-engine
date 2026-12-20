//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const BookRecoveryPath = "/internal/v2/futures/book-recovery"

var bookRecoverySymbol = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)

// FetchBookRecovery only reads the explicitly tagged loopback wallet route.
// Caller must hold a real, exclusive matcher processing fence before fetching.
func (c *Client) FetchBookRecovery(ctx context.Context, symbol string) (RecoverySnapshot, error) {
	if c == nil || !bookRecoverySymbol.MatchString(symbol) || !strings.HasSuffix(c.url, SettlementPath) {
		return RecoverySnapshot{}, errors.New("invalid V2 recovery request")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.url, SettlementPath)+BookRecoveryPath+"?symbol="+symbol, nil)
	if e != nil {
		return RecoverySnapshot{}, e
	}
	req.Header.Set("X-Engine-Secret", c.secret)
	res, e := c.http.Do(req)
	if e != nil {
		return RecoverySnapshot{}, ErrUnknown
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return RecoverySnapshot{}, &HTTPError{Status: res.StatusCode}
	}
	const max = 2 << 20
	raw, e := io.ReadAll(io.LimitReader(res.Body, max+1))
	if e != nil || len(raw) > max {
		return RecoverySnapshot{}, ErrUnknown
	}
	var r RecoverySnapshot
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil || r.Version != 2 || !r.Verified || r.Symbol != symbol || r.ThroughSequence < 0 {
		return RecoverySnapshot{}, ErrUnknown
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return RecoverySnapshot{}, ErrUnknown
	}
	return r, nil
}
