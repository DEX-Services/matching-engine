//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPagerSecret = "owned-disposable-rehearsal-key-0123456789"
const testPagerSymbol = "FIXTURE-BI2XUSD"

func fakeRecoveryScope(nonce string) recoveryIdentity {
	return recoveryIdentity{Protocol: 3, Symbol: testPagerSymbol, Nonce: nonce, SnapshotID: strings.Repeat("a", 32),
		ThroughSequence: 29, EventCount: 2, StateDigest: strings.Repeat("b", 64), ExpiresUnix: time.Now().Unix() + 20,
		OrderCount: 2, LotCount: 1, ReceiptCount: 2}
}
func fakeRecoveryPage(scope recoveryIdentity, cursor string) recoveryPage {
	r := recoveryPage{recoveryIdentity: scope}
	switch cursor {
	case "":
		r.Orders = []RecoveryOrder{{OrderID: "one"}, {OrderID: "two"}}
		r.NextCursor = "opaque-2"
	case "opaque-2":
		r.Offset, r.NextCursor = 2, "opaque-4"
		r.Lots = []RecoveryLot{{LotID: "lot"}}
		r.Receipts = []RecoveryReceipt{{Result: Result{EffectID: "one", Symbol: scope.Symbol, Version: 1, Status: "applied"}}}
	case "opaque-4":
		r.Offset, r.NextCursor = 4, "opaque-5"
		r.Receipts = []RecoveryReceipt{{Result: Result{EffectID: "two", Symbol: scope.Symbol, Version: 1, Status: "applied"}}}
	case "opaque-5":
		r.Offset, r.Sealed = 5, true
	}
	return r
}
func printRecoveryPage(t *testing.T, w http.ResponseWriter, p recoveryPage, change func([]byte) []byte) {
	t.Helper()
	raw, e := json.Marshal(p)
	if e != nil {
		t.Error(e)
		return
	}
	m := hmac.New(sha256.New, []byte(testPagerSecret))
	_, _ = m.Write([]byte(recoveryPageAuth))
	_, _ = m.Write(raw)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(recoverySigHead, hex.EncodeToString(m.Sum(nil)))
	if change != nil {
		raw = change(raw)
	}
	_, _ = w.Write(raw)
}

func TestFuturesV2PagedRecoveryClientRequiresCompleteSignedTranscript(t *testing.T) {
	for _, kind := range []string{"normal", "same-cursor-transport-retry", "empty", "tampered", "wrong-attempt", "wrong-symbol", "wrong-version", "stale-expiry",
		"wrong-count", "wrong-signed-digest", "gapped-offset", "duplicate-cursor", "wrong-row-section", "missing-middle", "missing-seal",
		"early-seal", "mutated-seal", "stale-seal", "receipt-duplicate", "redirect-denied", "ambiguous-timeout"} {
		t.Run(kind, func(t *testing.T) {
			var calls atomic.Int64
			var firstScope atomic.Pointer[recoveryIdentity]
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.Header.Get("X-Engine-Secret") != testPagerSecret || r.URL.Path != BookRecoveryPath || r.URL.RawQuery != "symbol="+testPagerSymbol ||
					!recoveryHex32.MatchString(r.Header.Get(recoveryNonceHead)) {
					t.Error("recovery did not use scoped service identity")
					w.WriteHeader(403)
					return
				}
				scope := fakeRecoveryScope(r.Header.Get(recoveryNonceHead))
				firstScope.CompareAndSwap(nil, &scope)
				cursor := r.Header.Get(recoveryCursorHead)
				if r.Header.Get(recoveryNonceHead) != firstScope.Load().Nonce {
					t.Error("same fetch switched nonce")
					w.WriteHeader(403)
					return
				}
				p := fakeRecoveryPage(*firstScope.Load(), cursor)
				var mutate func([]byte) []byte
				switch {
				case kind == "empty":
					p.EventCount, p.ThroughSequence, p.OrderCount, p.LotCount, p.ReceiptCount = 0, 0, 0, 0, 0
					p.Orders, p.Lots, p.Receipts = nil, nil, nil
					p.Offset, p.NextCursor, p.Sealed = 0, "opaque-empty", false
					if cursor == "opaque-empty" {
						p.NextCursor, p.Sealed = "", true
					}
				case kind == "same-cursor-transport-retry" && n == 2:
					if cursor != "opaque-2" {
						t.Error("attempt unexpectedly skipped continuation")
					}
					w.Header().Set("Content-Length", "9")
					_, _ = w.Write([]byte("abc"))
					return
				case kind == "same-cursor-transport-retry" && n == 3 && cursor != "opaque-2":
					t.Error("lost response was not retried at exact cursor")
				case kind == "tampered" && n == 2:
					mutate = func(b []byte) []byte { return append(b, ' ') }
				case kind == "wrong-attempt" && n == 2:
					p.Nonce = strings.Repeat("c", 32)
				case kind == "wrong-symbol" && n == 2:
					p.Symbol = "ANOTHER-CONTRACT"
				case kind == "wrong-version" && n == 1:
					p.Protocol = 2
				case kind == "stale-expiry" && n == 1:
					p.ExpiresUnix = time.Now().Unix() - 1
				case kind == "wrong-count" && n == 2:
					p.ReceiptCount--
				case kind == "wrong-signed-digest" && n == 2:
					p.StateDigest = strings.Repeat("c", 64)
				case kind == "gapped-offset" && n == 2:
					p.Offset++
				case kind == "duplicate-cursor" && n == 2:
					p.NextCursor = "opaque-2"
				case kind == "wrong-row-section" && n == 2:
					p.Orders = []RecoveryOrder{{OrderID: "extraneous"}}
					p.Lots = nil
				case kind == "missing-middle" && n == 2, kind == "missing-seal" && n == 4:
					w.WriteHeader(503)
					return
				case kind == "early-seal" && n == 2:
					p.Sealed, p.NextCursor, p.Lots, p.Receipts = true, "", nil, nil
				case kind == "mutated-seal" && n == 4:
					p.ThroughSequence++
				case kind == "stale-seal" && n == 4:
					w.WriteHeader(409)
					return
				case kind == "receipt-duplicate" && n == 3:
					p.Receipts[0].EffectID = "one"
				case kind == "redirect-denied" && n == 2:
					http.Redirect(w, r, "/malformed-redirect", http.StatusTemporaryRedirect)
					return
				case kind == "ambiguous-timeout" && n == 2:
					<-r.Context().Done()
					return
				}
				printRecoveryPage(t, w, p, mutate)
			}))
			defer s.Close()
			c, e := NewClient(s.URL, testPagerSecret)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			ctx := context.Background()
			if kind == "ambiguous-timeout" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
			}
			x, e := c.FetchBookRecovery(ctx, testPagerSymbol)
			switch kind {
			case "normal", "same-cursor-transport-retry", "empty":
				wantOrders, wantLots, wantReceipts, wantCalls := 2, 1, 2, int64(4)
				if kind == "same-cursor-transport-retry" {
					wantCalls++
				}
				if kind == "empty" {
					wantOrders, wantLots, wantReceipts, wantCalls = 0, 0, 0, 2
				}
				if e != nil || !x.Verified || x.Version != 2 || len(x.Orders) != wantOrders || len(x.Lots) != wantLots ||
					len(x.Receipts) != wantReceipts || calls.Load() != wantCalls {
					t.Fatalf("complete transcript: %v calls=%d snapshot=%s", e, calls.Load(), fmt.Sprint(x))
				}
			default:
				if e == nil || !reflect.DeepEqual(x, RecoverySnapshot{}) {
					t.Fatalf("unverified %s leaked partial state: e=%v snapshot=%+v", kind, e, x)
				}
			}
		})
	}
}

func TestFuturesV2RestrictedTranscriptRejectsWrongProofAndMode(t *testing.T) {
	for _, name := range []string{"valid", "missing", "null", "weak escrow", "bad digest", "changing version", "multiple receipt state", "wrong domain", "missing scope on seal", "ordinary not allowed"} {
		t.Run(name, func(t *testing.T) {
			var frame atomic.Int64
			var first atomic.Pointer[recoveryIdentity]
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := frame.Add(1)
				ordinary := name == "ordinary not allowed"
				path, domain := RestrictedBookRecoveryPath, restrictedRecoveryPageAuth
				if ordinary {
					path, domain = BookRecoveryPath, recoveryPageAuth
				}
				if r.URL.Path != path || r.Header.Get("X-Engine-Secret") != testPagerSecret {
					t.Error("wrong private scope before decoding")
					w.WriteHeader(403)
					return
				}
				scope := fakeRecoveryScope(r.Header.Get(recoveryNonceHead))
				first.CompareAndSwap(nil, &scope)
				p := fakeRecoveryPage(*first.Load(), r.Header.Get(recoveryCursorHead))
				rest := RecoveryRestriction{"fixed-pending-window", 1, 1, 18_000_000, 18_000_000, strings.Repeat("d", 64)}
				if name == "weak escrow" {
					rest.EscrowRaw--
				}
				if name == "bad digest" {
					rest.ProofDigest = "changed"
				}
				if name == "changing version" && i > 1 {
					rest.WindowVersion++
				}
				if name == "multiple receipt state" {
					rest.PendingCount = scope.ThroughSequence + 1
				}
				p.Restriction, _ = json.Marshal(rest)
				if name == "missing" || (name == "missing scope on seal" && p.Sealed) {
					p.Restriction = nil
				}
				if name == "null" {
					p.Restriction = json.RawMessage("null")
				}
				if name == "wrong domain" {
					domain = recoveryPageAuth
				}
				wire, e := json.Marshal(p)
				if e != nil {
					t.Error(e)
					return
				}
				m := hmac.New(sha256.New, []byte(testPagerSecret))
				_, _ = m.Write([]byte(domain))
				_, _ = m.Write(wire)
				w.Header().Set(recoverySigHead, hex.EncodeToString(m.Sum(nil)))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(wire)
			}))
			defer server.Close()
			c, e := NewClient(server.URL, testPagerSecret)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			s, e := c.fetchCompleteRecovery(context.Background(), testPagerSymbol, name != "ordinary not allowed")
			if name == "valid" {
				if e != nil || s.Restriction == nil || s.Restriction.PendingCount != 1 || len(s.Receipts) != 2 {
					t.Fatalf("complete correct restricted seal: %v", e)
				}
				if b, e := RestoreVerifiedBook(context.Background(), s, nil, c); e == nil || b != nil {
					t.Fatal("restricted transcript entered ordinary Book")
				}
			} else if e == nil || !reflect.DeepEqual(s, RecoverySnapshot{}) {
				t.Fatalf("untrusted or mis-scoped restricted projection exposed partial state: %+v %v", s, e)
			}
		})
	}
}
