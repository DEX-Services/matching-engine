//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const BookRecoveryPath = "/internal/v2/futures/book-recovery"
const RestrictedBookRecoveryPath = "/internal/v2/futures/restricted-book-recovery"

const (
	recoveryPageAuth           = "BitDx Futures V2 recovery page v3\x00"
	restrictedRecoveryPageAuth = "BitDx Futures V2 restricted recovery page v3\x00"
	recoveryNonceHead          = "X-Bitdx-Recovery-Nonce"
	recoveryCursorHead         = "X-Bitdx-Recovery-Cursor"
	recoverySigHead            = "X-Bitdx-Recovery-Signature"
	recoveryMaxPage            = 2 << 20
	recoveryMaxBytes           = 64 << 20
	recoveryMaxRequests        = 1024
	recoveryMaxRows            = 20000
	recoveryMaxReceipts        = 100000
)

var (
	bookRecoverySymbol = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)
	recoveryHex32      = regexp.MustCompile(`^[a-f0-9]{32}$`)
	recoveryHex64      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	recoveryCursor     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,256}$`)
)

type recoveryIdentity struct {
	Protocol        int    `json:"version"`
	Symbol          string `json:"symbol"`
	Nonce           string `json:"nonce"`
	SnapshotID      string `json:"snapshotId"`
	ThroughSequence int64  `json:"throughSequence"`
	EventCount      int    `json:"eventCount"`
	StateDigest     string `json:"stateDigest"`
	ExpiresUnix     int64  `json:"expiresUnix"`
	OrderCount      int    `json:"orderCount"`
	LotCount        int    `json:"lotCount"`
	ReceiptCount    int    `json:"receiptCount"`
}
type recoveryPage struct {
	recoveryIdentity
	Offset      int               `json:"offset"`
	NextCursor  string            `json:"nextCursor"`
	Sealed      bool              `json:"sealed"`
	Orders      []RecoveryOrder   `json:"orders"`
	Lots        []RecoveryLot     `json:"lots"`
	Receipts    []RecoveryReceipt `json:"receipts"`
	Restriction json.RawMessage   `json:"restriction,omitempty"`
}

func (i recoveryIdentity) valid(symbol, nonce string, unix int64) bool {
	return i.Protocol == 3 && i.Symbol == symbol && i.Nonce == nonce &&
		recoveryHex32.MatchString(i.SnapshotID) && recoveryHex64.MatchString(i.StateDigest) &&
		i.ExpiresUnix > unix && i.ExpiresUnix <= unix+120 && i.ThroughSequence >= 0 &&
		i.OrderCount >= 0 && i.OrderCount <= recoveryMaxRows && i.LotCount >= 0 && i.LotCount <= recoveryMaxRows &&
		i.ReceiptCount >= 0 && i.ReceiptCount <= recoveryMaxReceipts && i.EventCount == i.ReceiptCount &&
		int64(i.EventCount) <= i.ThroughSequence && (i.EventCount == 0) == (i.ThroughSequence == 0) &&
		(i.EventCount != 0 || (i.OrderCount == 0 && i.LotCount == 0))
}

func (i recoveryIdentity) total() int { return i.OrderCount + i.LotCount + i.ReceiptCount }

// FetchBookRecovery only reads explicitly tagged loopback wallet routes. The
// owner must already exclude other matching/settlement writers. An incomplete
// transcript always returns an empty snapshot: no partial orders or funds
// can be published before the service seals the still-current exact watermark.
func (c *Client) FetchBookRecovery(ctx context.Context, symbol string) (RecoverySnapshot, error) {
	return c.fetchCompleteRecovery(ctx, symbol, false)
}

func (c *Client) fetchCompleteRecovery(ctx context.Context, symbol string, restricted bool) (RecoverySnapshot, error) {
	if ctx == nil || c == nil || c.http == nil || !bookRecoverySymbol.MatchString(symbol) || !strings.HasSuffix(c.url, SettlementPath) {
		return RecoverySnapshot{}, errors.New("invalid V2 recovery request")
	}
	ctx, done := context.WithTimeout(ctx, 60*time.Second)
	defer done()
	var n [16]byte
	if _, e := rand.Read(n[:]); e != nil {
		return RecoverySnapshot{}, ErrUnknown
	}
	nonce := hex.EncodeToString(n[:])
	path, domain := BookRecoveryPath, recoveryPageAuth
	if restricted {
		path, domain = RestrictedBookRecoveryPath, restrictedRecoveryPageAuth
	}
	url := strings.TrimSuffix(c.url, SettlementPath) + path + "?symbol=" + symbol
	var restriction RecoveryRestriction
	var staged RecoverySnapshot
	var scope recoveryIdentity
	var cursor string
	seen := make(map[string]bool)
	receipts := make(map[string]bool)
	offset, spent := 0, 0
	for request := 0; request < recoveryMaxRequests; request++ {
		if ctx.Err() != nil {
			break
		}
		r, size, e := c.fetchRecoveryPage(ctx, url, nonce, cursor, domain)
		if e != nil {
			return RecoverySnapshot{}, e
		}
		spent += size
		if spent > recoveryMaxBytes || !r.recoveryIdentity.valid(symbol, nonce, time.Now().Unix()) {
			break
		}
		if restricted {
			if len(r.Restriction) == 0 {
				break
			}
			d := json.NewDecoder(bytes.NewReader(r.Restriction))
			d.DisallowUnknownFields()
			var observed RecoveryRestriction
			if d.Decode(&observed) != nil || d.Decode(new(any)) != io.EOF || !observed.valid(r.ThroughSequence) {
				break
			}
			if request == 0 {
				restriction = observed
			}
			if observed != restriction {
				break
			}
		} else if len(r.Restriction) != 0 {
			break
		}
		if request == 0 {
			scope = r.recoveryIdentity
		}
		if scope != r.recoveryIdentity || r.Offset != offset {
			break
		}
		n := len(r.Orders) + len(r.Lots) + len(r.Receipts)
		if r.Sealed {
			if request > 0 && offset == scope.total() && n == 0 && r.NextCursor == "" && ctx.Err() == nil {
				staged.Version = 2
				staged.Symbol = scope.Symbol
				staged.ThroughSequence = scope.ThroughSequence
				staged.Verified = true
				staged.Seal = &RecoverySeal{scope.SnapshotID, scope.StateDigest, scope.EventCount, scope.ExpiresUnix}
				if restricted {
					staged.Restriction = &restriction
				}
				return staged, nil
			}
			break
		}
		if !recoveryCursor.MatchString(r.NextCursor) || seen[r.NextCursor] || n > scope.total()-offset ||
			(n == 0 && (scope.total() != 0 || request != 0)) {
			break
		}
		// Varying page sizes are allowed. Row sections must nevertheless
		// cover exactly the pending contiguous slice of the disclosed totals.
		wantOrders := min(n, max(0, scope.OrderCount-offset))
		wantLots := min(n-wantOrders, max(0, scope.OrderCount+scope.LotCount-offset-wantOrders))
		if len(r.Orders) != wantOrders || len(r.Lots) != wantLots || len(r.Receipts) != n-wantOrders-wantLots {
			break
		}
		for _, x := range r.Receipts {
			if !id.MatchString(x.EffectID) || x.Symbol != scope.Symbol || x.Version < 1 || x.Status != "applied" ||
				x.Replayed || receipts[x.EffectID] {
				return RecoverySnapshot{}, ErrUnknown
			}
			receipts[x.EffectID] = true
		}
		staged.Orders = append(staged.Orders, r.Orders...)
		staged.Lots = append(staged.Lots, r.Lots...)
		staged.Receipts = append(staged.Receipts, r.Receipts...)
		offset += n
		cursor = r.NextCursor
		seen[cursor] = true
	}
	return RecoverySnapshot{}, ErrUnknown
}

func (c *Client) fetchRecoveryPage(ctx context.Context, url, nonce, cursor, domain string) (recoveryPage, int, error) {
	// Retrying the same cursor is a pure fetch; it keeps the nonce and offset.
	// Initial snapshot selection or an authoritative conflict never retries.
	attempts := 1
	if cursor != "" {
		attempts = 2
	}
	for range attempts {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if e != nil {
			break
		}
		req.Header.Set("X-Engine-Secret", c.secret)
		req.Header.Set(recoveryNonceHead, nonce)
		if cursor != "" {
			req.Header.Set(recoveryCursorHead, cursor)
		}
		res, e := c.http.Do(req)
		if e != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			return recoveryPage{}, 0, &HTTPError{Status: res.StatusCode}
		}
		mt, _, mtErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
		raw, e := io.ReadAll(io.LimitReader(res.Body, recoveryMaxPage+1))
		_ = res.Body.Close()
		if e != nil {
			continue
		}
		sigs := res.Header.Values(recoverySigHead)
		if mtErr != nil || mt != "application/json" || len(raw) > recoveryMaxPage || len(sigs) != 1 || !recoveryHex64.MatchString(sigs[0]) {
			break
		}
		sig, _ := hex.DecodeString(sigs[0])
		m := hmac.New(sha256.New, []byte(c.secret))
		_, _ = m.Write([]byte(domain))
		_, _ = m.Write(raw)
		if !hmac.Equal(sig, m.Sum(nil)) {
			break
		}
		var r recoveryPage
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
			break
		}
		return r, len(raw), nil
	}
	return recoveryPage{}, 0, ErrUnknown
}
