package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// This characterizes the CURRENT standard wallet ABI, not a proposed migration.
// Use fresh disposable PostgreSQL and an empty child process working directory.
// Passing this test intentionally does not claim that production owns a Futures
// fee reserve, approves any liquidation fee policy, or can settle ADL.
func TestE2E_StandardWalletFuturesFeeLockContract(t *testing.T) {
	lookup := e2eEnabled(t)
	addr := net.ParseIP(lookup.Hostname())
	require.NotNil(t, addr)
	require.True(t, addr.IsLoopback(), "wallet contract test requires isolated localhost PostgreSQL")
	cwd, e := os.Getwd()
	require.NoError(t, e)
	_, e = os.Lstat(filepath.Join(cwd, ".env"))
	require.True(t, errors.Is(e, os.ErrNotExist), "wallet contract test refuses to load any checkout .env")
	s := newE2EStack(t)
	s.startBackend()
	s.addUser("wallet-contract-owner", "100000000")
	s.addUser("wallet-contract-fully-held", "10000000")
	s.addUser("wallet-contract-control", "2000000")
	owner, held, control := "wallet-contract-owner", "wallet-contract-fully-held", "wallet-contract-control"
	post := func(path, key string, v any, want int) {
		t.Helper()
		buf, e := json.Marshal(v)
		require.NoError(t, e)
		req, e := http.NewRequest(http.MethodPost, "http://"+s.beAddr+path, bytes.NewReader(buf))
		require.NoError(t, e)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Engine-Secret", e2eSecret)
		req.Header.Set("Idempotency-Key", key)
		r, e := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		require.NoError(t, e)
		defer r.Body.Close()
		require.Equal(t, want, r.StatusCode, path+" "+key)
	}
	wallet := func(id string) map[string]any {
		return map[string]any{"userId": id, "market": "FUTURES", "asset": "BI2XUSD"}
	}
	lock := func(id, key, amount string) {
		p := wallet(id)
		p["amount"] = amount
		post("/internal/balance/lock", key, p, 200)
	}
	leg := func(id, op, amount string) map[string]any {
		p := wallet(id)
		p["op"] = op
		p["amount"] = amount
		return p
	}
	fee := func(id, cat, amount, ref string) map[string]any {
		return map[string]any{"payerUserId": id, "asset": "BI2XUSD", "category": cat, "amount": amount, "tradeRef": ref, "fromAvailable": true}
	}
	apply := func(key string, legs []map[string]any, fees []map[string]any, want int) {
		post("/internal/settlement/fill", key, map[string]any{"legs": legs, "fees": fees}, want)
	}
	row := func(id, total, locked string) {
		t.Helper()
		a, b := s.backendRow(id)
		require.Equal(t, total, a)
		require.Equal(t, locked, b)
	}
	lock(owner, "contract-order-hold", "99997590")
	row(owner, "100000000", "99997590")
	opening := []map[string]any{leg(owner, "settle_locked", "83020000"), leg(owner, "unlock", "373590")}
	apply("contract-open", opening, []map[string]any{fee(owner, "futures", "373590", "contract-open")}, 200)
	apply("contract-open", opening, []map[string]any{fee(owner, "futures", "373590", "contract-open")}, 200)
	// The residual number is compatible arithmetically, but is yet just one
	// aggregate FUTURES lock, not a position-owned reserve.
	row(owner, "16606410", "16604000")
	unsupported := leg(owner, "unlock", "6604000")
	unsupported["spotFokOrderId"] = "contract-position"
	apply("contract-futures-owned-rejected", []map[string]any{unsupported}, nil, 409)
	row(owner, "16606410", "16604000")

	partial := []map[string]any{leg(owner, "credit", "33020000"), leg(owner, "unlock", "6604000")}
	partialFees := []map[string]any{fee(owner, "futures", "148590", "contract-close-part")}
	apply("contract-close-part", partial, partialFees, 200)
	row(owner, "49477820", "10000000")
	// New ownership/incident envelopes do not reach the ABI's normalized
	// idempotency fingerprint. Prove that they cannot version or identify a
	// reserve: this is a harmless replay of the ALREADY applied fixture effect.
	partial[1]["futuresFeeReserveId"] = "next-proposed-position-version"
	post("/internal/settlement/fill", "contract-close-part", map[string]any{"legs": partial, "fees": partialFees,
		"incidentId": "proposed-envelope", "fundingProofIds": []string{"proposed-proof"}}, 200)
	row(owner, "49477820", "10000000")

	lock(owner, "contract-other-order", "2000000")
	row(owner, "49477820", "12000000")
	release := wallet(owner)
	release["amount"] = "2000000"
	post("/internal/balance/unlock", "contract-cancel-other", release, 200)
	post("/internal/balance/unlock", "contract-cancel-other", release, 200)
	row(owner, "49477820", "10000000")

	// Existing available-only forced fee cannot consume any separately intended
	// lock. It rejects the whole batch, preserving another, unrelated lock.
	// No real fee schedule or ordinary liquidation policy is inferred here.
	lock(held, "contract-fully-held", "10000000")
	lock(control, "contract-control-hold", "1000000")
	apply("contract-forced-source-rejected", []map[string]any{leg(control, "unlock", "1000000")},
		[]map[string]any{fee(held, "liquidation", "10000000", "contract-forced-source")}, 409)
	row(held, "10000000", "10000000")
	row(control, "2000000", "1000000")
	ctx := context.Background()
	var n int
	require.NoError(t, s.direct.QueryRow(ctx, "SELECT count(*) FROM internal_idempotency_keys WHERE endpoint='/internal/settlement/fill' AND key='contract-forced-source-rejected'").Scan(&n))
	require.Zero(t, n, "rejected transaction cannot publish a successful idempotency receipt")
	require.NoError(t, s.direct.QueryRow(ctx, "SELECT count(*) FROM platform_treasury_entries WHERE account_id=$1 AND category='liquidation'", held).Scan(&n))
	require.Zero(t, n, "unfunded forced fee cannot reach treasury")

	final := []map[string]any{leg(owner, "credit", "50000000"), leg(owner, "unlock", "10000000")}
	finalFees := []map[string]any{fee(owner, "futures", "225000", "contract-close-final")}
	apply("contract-close-final", final, finalFees, 200)
	apply("contract-close-final", final, finalFees, 200)
	row(owner, "99252820", "0")
	var sum string
	require.NoError(t, s.direct.QueryRow(ctx, "SELECT count(*),COALESCE(sum(amount_raw),0)::text FROM platform_treasury_entries WHERE account_id=$1 AND category='futures'", owner).Scan(&n, &sum))
	require.Equal(t, 3, n)
	require.Equal(t, "747180", sum)
	t.Log("standard wallet accepted legacy pooled opening, partial/final refund and replay; rejects owned Futures hold effect and available-only debit of locked collateral; additional reserve/incident metadata is not part of its idempotent ABI")
}
