//go:build linux || darwin

package bi2xstandingreader

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/standingmark"
)

func writeFixture(t *testing.T, p string, b []byte) {
	t.Helper()
	f, e := os.CreateTemp(filepath.Dir(p), ".next-reader-")
	if e != nil {
		t.Fatal(e)
	}
	n := f.Name()
	defer os.Remove(n)
	if _, e = f.Write(b); e != nil || f.Close() != nil || os.Rename(n, p) != nil {
		t.Fatal("writing owner fixture")
	}
}
func seedFixtureFloor(t *testing.T, p, sha string) {
	t.Helper()
	b, _ := json.Marshal(floor{Version: 1, PolicySHA256: sha})
	f, e := os.OpenFile(filepath.Join(p, floorFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("fixture must have a fresh owner-only floor", e)
	}
	if _, e = f.Write(b); e != nil || f.Sync() != nil || f.Close() != nil {
		t.Fatal("fixture floor write")
	}
}
func rawMark(ms int64, q string, px string) []byte {
	return []byte(fmt.Sprintf("{\"asset\":\"BI2X\",\"source\":\"bitdxfeed:BI2X\",\"quote_asset\":%q,\"last\":%s,\"timestamp_ms\":%d,\"change_percent\":0,\"high_24h\":8,\"low_24h\":7,\"quote_volume\":1000}", q, px, ms))
}
func policyFixture(t *testing.T, root string, now time.Time) (policy, string, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tls, secret, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	body, e := x509.CreateCertificate(rand.Reader, ca, ca, tls, secret)
	if e != nil {
		t.Fatal(e)
	}
	a := policy{Version: 1, Role: standingmark.Reader, HostRef: "fixture-host", ReleaseRef: "fixture-release", Contract: contract, Key: key, Source: source, Quote: quote,
		Address: "127.0.0.1:1", ServerName: "127.0.0.1", ServerSPKISHA256: strings.Repeat("a", 64), ServerCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: body}),
		ReaderUsername: "fixture-only-reader", ReaderPassword: strings.Repeat("b", 40), LeaseIssuer: p, InitialGeneration: 1}
	raw, e := json.Marshal(a)
	if e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(root, "policy.json"), raw)
	return a, digest(raw), k
}
func signedReader(t *testing.T, root string, p policy, k ed25519.PrivateKey, d string, gen uint64, l, u time.Time, role, status string) {
	t.Helper()
	c := standingmark.Claims{Version: 1, Role: role, HostRef: p.HostRef, ReleaseRef: p.ReleaseRef, PolicySHA256: d, Generation: gen, NotBeforeUnixMS: l.UnixMilli(), ExpiresUnixMS: u.UnixMilli(), Status: status}
	b, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	outer, e := json.Marshal(map[string][]byte{"claims": b, "signature": ed25519.Sign(k, append([]byte(standingmark.Domain), b...))})
	if e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(root, "lease.json"), outer)
}

func TestStandingReaderRequiresLeaseAndPersistentMonotonicSource(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path, l, st := paths(dir)
	if e := os.Mkdir(st, 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	p, sha, k := policyFixture(t, dir, now)
	if r, e := openReader(path, l, st, sha); r != nil || !errors.Is(e, errReaderScope) {
		t.Fatal("missing durable floor permitted")
	}
	seedFixtureFloor(t, st, sha)
	n := 0
	raw := rawMark(now.UnixMilli(), quote, "7.5")
	newReader := func() *reader {
		r, e := openReader(path, l, st, sha)
		if e != nil {
			t.Fatal(e)
		}
		r.now = func() time.Time { return now }
		r.fetch = func(context.Context) ([]byte, error) { n++; return raw, nil }
		return r
	}
	r := newReader()
	defer r.close()
	try := func(wantErr error, want string) {
		t.Helper()
		o, e := r.step(t.Context())
		if o.State != want || !errors.Is(e, wantErr) {
			t.Fatal("unexpected standing observation state", o.State, e)
		}
	}
	try(errReaderScope, "")
	if n != 0 {
		t.Fatal("missing lease dialed")
	}
	signedReader(t, dir, p, k, sha, 1, now.Add(-time.Second), now.Add(time.Minute), standingmark.Writer, "active")
	try(errReaderScope, "")
	if n != 0 {
		t.Fatal("writer lease dialed reader")
	}
	signedReader(t, dir, p, k, sha, 1, now.Add(-time.Second), now.Add(time.Minute), standingmark.Reader, "active")
	try(nil, "MARK_VERIFIED")
	try(nil, "")
	raw = rawMark(now.UnixMilli(), quote, "7.6")
	try(errReadWithheld, "")
	raw = rawMark(now.UnixMilli()-1, quote, "7.5")
	try(errReadWithheld, "")

	// A higher lease arriving inside a read cannot approve that old sample.
	now = now.Add(time.Second)
	raw = rawMark(now.UnixMilli(), quote, "7.5")
	r.fetch = func(context.Context) ([]byte, error) {
		n++
		signedReader(t, dir, p, k, sha, 2, now.Add(-time.Second), now.Add(time.Minute), standingmark.Reader, "active")
		return raw, nil
	}
	try(errReadWithheld, "")
	r.close()
	r = newReader()
	try(nil, "MARK_VERIFIED")
	nBefore := n
	signedReader(t, dir, p, k, sha, 1, now.Add(-time.Second), now.Add(time.Minute), standingmark.Reader, "active")
	try(errReaderScope, "")
	if n != nBefore {
		t.Fatal("downgraded cold lease dialed")
	}
	signedReader(t, dir, p, k, sha, 3, now.Add(-time.Minute), now.Add(-time.Second), standingmark.Reader, "revoked")
	try(standingmark.ErrRevoked, "")
	r.close()
	r = newReader()
	defer r.close()
	signedReader(t, dir, p, k, sha, 4, now.Add(-time.Second), now.Add(time.Minute), standingmark.Reader, "active")
	try(standingmark.ErrRevoked, "")
	if n != nBefore {
		t.Fatal("sticky revoked reader dialed")
	}
}

func TestStandingParserRejectsLegacyStaleFutureAndDuplicate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	if m, e := parseMark(rawMark(now.UnixMilli(), quote, "7.25"), now); e != nil || m.Price <= 0 || m.SourceUnixMS != now.UnixMilli() {
		t.Fatal("exact mark refused", e)
	}
	for _, v := range [][]byte{
		rawMark(now.UnixMilli(), "BIUSDB", "7.25"), rawMark(now.UnixMilli(), "USDT", "7.25"),
		rawMark(now.UnixMilli()+1, quote, "7.25"), rawMark(now.UnixMilli()-4000, quote, "7.25"),
		rawMark(now.UnixMilli(), quote, "0"), rawMark(now.UnixMilli(), quote, "1e1"),
		[]byte(strings.Replace(string(rawMark(now.UnixMilli(), quote, "7.25")), "\"asset\":", "\"asset\":\"BI2X\",\"asset\":", 1)),
	} {
		if _, e := parseMark(v, now); !errors.Is(e, errReadWithheld) {
			t.Fatal("mis-scoped or stale mark parsed")
		}
	}
}

// Explicit true-TLS fixture child. No env hook exists in the production main.
func TestNativeBI2XStandingReaderInterop(t *testing.T) {
	dir := os.Getenv("BITDX_BI2X_STANDING_READER_PROBE_DIR")
	if dir == "" {
		t.Skip("true TLS fixture only")
	}
	p, e := filepath.EvalSymlinks(dir)
	if e != nil || p != dir || filepath.Dir(p) != "/tmp" || !strings.HasPrefix(filepath.Base(p), "bitdx-bi2x-standing-") {
		t.Fatal("refused unrelated reader fixture")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	i, e := root.Stat(".")
	if e != nil || !i.IsDir() || !privateOwner(i, 0700) {
		t.Fatal("refused nonprivate fixture")
	}
	owned, e := readOwned(root, "reader-fixture.marker")
	if e != nil || string(owned) != "BITDX_BI2X_STANDING_MARK_READER_V1\n" {
		t.Fatal("wrong reader fixture marker")
	}
	b, e := readOwned(root, "reader-probe.json")
	var request struct {
		Expect               string `json:"expect"`
		PolicySHA256         string `json:"policySha256"`
		ExpectedSourceUnixMS int64  `json:"expectedSourceUnixMs,omitempty"`
		ExpectedPrice        string `json:"expectedPrice,omitempty"`
	}
	if e != nil || json.Unmarshal(b, &request) != nil || !validDigest(request.PolicySHA256) {
		t.Fatal("bad fixture request")
	}
	path, l, st := paths(dir)
	if request.Expect == "seed" {
		p, _, e := loadPolicy(path, request.PolicySHA256)
		if e != nil || !strings.HasPrefix(p.Address, "127.0.0.1:") {
			t.Fatal("fixture policy is not loopback")
		}
		s, e := root.Stat("state")
		if e != nil || !s.IsDir() || !privateOwner(s, 0700) {
			t.Fatal("fixture state is not private")
		}
		actual, e := filepath.EvalSymlinks(st)
		if e != nil || actual != st {
			t.Fatal("fixture state not isolated")
		}
		seedFixtureFloor(t, st, request.PolicySHA256)
		t.Log("NATIVE_BI2X_STANDING_READER_SEED")
		return
	}
	policy, _, e := loadPolicy(path, request.PolicySHA256)
	if e != nil || !strings.HasPrefix(policy.Address, "127.0.0.1:") {
		t.Fatal("fixture policy is not loopback")
	}
	r, e := openReader(path, l, st, request.PolicySHA256)
	if e != nil {
		if request.Expect == "lease-refused" {
			t.Log("NATIVE_BI2X_STANDING_READER_LEASE_REFUSED")
			return
		}
		t.Fatal("private reader did not open")
	}
	defer r.close()
	actual := r.fetch
	calls := 0
	matchedPrice := false
	r.fetch = func(ctx context.Context) ([]byte, error) {
		calls++
		b, e := actual(ctx)
		if request.ExpectedPrice != "" && e == nil {
			// Compare the exact TLS bytes with the matcher parser; never echo
			// the mark or credentials as part of the fixture verdict.
			if m, parseErr := parseMark(b, r.now().UTC()); parseErr == nil {
				if m.Price.String() != request.ExpectedPrice {
					t.Error("native parser did not preserve the independent fixture decimal")
				} else {
					matchedPrice = true
				}
			}
		}
		return b, e
	}
	if request.Expect == "serve" {
		ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
		defer stop()
		if e = r.serve(ctx, pollEvery, os.Stdout); e != nil {
			if !errors.Is(e, errReaderScope) && !errors.Is(e, standingmark.ErrRevoked) {
				t.Fatal("continuous reader failed")
			}
			t.Log("NATIVE_BI2X_STANDING_READER_SERVE_LEASE_WITHHELD")
		} else {
			t.Log("NATIVE_BI2X_STANDING_READER_SERVE_DONE")
		}
		return
	}
	x, e := r.step(t.Context())
	switch request.Expect {
	case "fresh":
		if e != nil || calls != 1 || x.State != "MARK_VERIFIED" || x.SourceTimestampUnixMS <= 0 ||
			(request.ExpectedSourceUnixMS > 0 && x.SourceTimestampUnixMS != request.ExpectedSourceUnixMS) || (request.ExpectedPrice != "" && !matchedPrice) {
			t.Fatal("exact true TLS probe did not verify", e)
		}
		b, _ := json.Marshal(x)
		fmt.Fprintln(os.Stdout, string(b))
	case "same":
		if e != nil || calls != 1 || x.State != "" {
			t.Fatal("same source row not a silent no-op", e)
		}
	case "mark-refused":
		if !errors.Is(e, errReadWithheld) || calls != 1 || x.State != "" {
			t.Fatal("out-of-policy mark not withheld")
		}
	case "lease-refused":
		if e == nil || errors.Is(e, errReadWithheld) || calls != 0 || x.State != "" {
			t.Fatal("lease refusal did not stop before TLS")
		}
	default:
		t.Fatal("unknown native probe action")
	}
	t.Log("NATIVE_BI2X_STANDING_READER_" + strings.ReplaceAll(strings.ToUpper(request.Expect), "-", "_"))
}

func TestStandingReaderRejectsLinkedOwnerFloorAndMarker(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	sha := strings.Repeat("a", 64)
	seedFixtureFloor(t, dir, sha)
	f, e := openFloor(dir, sha)
	if e != nil || f == nil {
		t.Fatal("genuine rooted floor refused", e)
	}
	defer f.close()
	target := filepath.Join(dir, "pointed-floor.json")
	if e = os.Rename(filepath.Join(dir, floorFile), target); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Base(target), filepath.Join(dir, floorFile)); e != nil {
		t.Fatal(e)
	}
	if e = f.check(); !errors.Is(e, errReaderScope) {
		t.Fatal("running reader trusted linked floor")
	}
	if cold, e := openFloor(dir, sha); cold != nil || !errors.Is(e, errReaderScope) {
		t.Fatal("cold reader trusted linked floor")
	}
	if e = os.Remove(filepath.Join(dir, floorFile)); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(target, filepath.Join(dir, floorFile)); e != nil {
		t.Fatal(e)
	}
	if _, e = readOwned(f.root, floorFile); !errors.Is(e, errReaderScope) {
		t.Fatal("reader trusted multiply linked protected file")
	}
	if e = os.Remove(filepath.Join(dir, floorFile)); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Base(target), filepath.Join(dir, "reader-fixture.marker")); e != nil {
		t.Fatal(e)
	}
	if _, e = readOwned(f.root, "reader-fixture.marker"); !errors.Is(e, errReaderScope) {
		t.Fatal("fixture evidence trusted a contained alias")
	}
}

func TestStandingReaderRejectsKnownWriterPrincipal(t *testing.T) {
	// The real standing reader intentionally refuses aliased directories.
	// Resolve only our synthetic temporary path on macOS before using it.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	p, sha, _ := policyFixture(t, root, time.Now().UTC())
	if _, c, e := loadPolicy(filepath.Join(root, "policy.json"), sha); e != nil || c == nil {
		t.Fatal("ordinary synthetic reader policy refused", e)
	}
	for _, user := range []string{"default", "bitdx-v2-bi2x-writer"} {
		t.Run(user, func(t *testing.T) {
			bad := p
			bad.ReaderUsername = user
			raw, e := json.Marshal(bad)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(root, user+".json")
			writeFixture(t, path, raw)
			if _, c, e := loadPolicy(path, digest(raw)); !errors.Is(e, errReaderScope) || c != nil {
				t.Fatal("known non-reader principal constructed a reader")
			}
		})
	}
}

func TestStandingReaderTypedObservationAfterFinalDurableCheck(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var err error
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	path, l, st := paths(dir)
	if e := os.Mkdir(st, 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	p, sha, k := policyFixture(t, dir, now)
	seedFixtureFloor(t, st, sha)
	from, to := now.Add(-time.Second), now.Add(time.Minute)
	signedReader(t, dir, p, k, sha, 1, from, to, standingmark.Reader, "active")
	r, e := openReader(path, l, st, sha)
	if e != nil {
		t.Fatal(e)
	}
	handle := &Reader{core: r}
	defer handle.Close()
	copyHandle := *handle
	// Opening a second actual floor/session owner must fail before any
	// mark I/O, even when the typed API is available.
	if extra, e := openReader(path, l, st, sha); e == nil || extra != nil {
		if extra != nil {
			extra.close()
		}
		t.Fatal("second standing session acquired")
	}
	calls := 0
	frame := rawMark(now.UnixMilli(), quote, "7.5")
	clock := now
	r.now = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	r.fetch = func(context.Context) ([]byte, error) { calls++; return frame, nil }
	obs, e := handle.Observe(t.Context())
	if e != nil || obs == nil || calls != 1 || obs.HostRef != p.HostRef || obs.ReleaseRef != p.ReleaseRef || obs.ReaderPolicySHA256 != sha ||
		obs.ReaderLeaseGeneration != 1 || obs.ReaderLeaseStartMillis != from.UnixMilli() || obs.ReaderLeaseEndMillis != to.UnixMilli() ||
		obs.PriceRaw != 750000000 || obs.SourceTimestampMillis != now.UnixMilli() || obs.ReadAtMillis != r.lastWallMS ||
		obs.ReadAtMillis <= obs.SourceTimestampMillis || obs.RawFrameSHA256 != digest(frame) ||
		r.floor.state.MarkUnixMS != obs.SourceTimestampMillis || r.floor.state.MarkDigest != obs.RawFrameSHA256 {
		t.Fatal("typed observation not the final durable exact source/lease observation", e)
	}
	// No duplicate, out-of-policy or post-close typed sample may appear.
	if again, e := copyHandle.Observe(t.Context()); e != nil || again != nil || calls != 2 {
		t.Fatal("duplicate typed mark was emitted", e)
	}
	frame = rawMark(clock.UnixMilli(), quote, "7.6")
	r.fetch = func(context.Context) ([]byte, error) {
		calls++
		signedReader(t, dir, p, k, sha, 2, clock.Add(-time.Second), clock.Add(time.Minute), standingmark.Reader, "active")
		return frame, nil
	}
	if x, e := handle.Observe(t.Context()); x != nil || !errors.Is(e, errReadWithheld) {
		t.Fatal("changed lease authorized old mark", e)
	}
	handle.Close()
	before := calls
	if x, e := copyHandle.Observe(t.Context()); x != nil || e == nil || calls != before {
		t.Fatal("closed reader emitted or fetched", e)
	}
}

func TestStandingReaderNativeLeaseEnvelopeExactSingleObservation(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path, leasePath, st := paths(dir)
	if e = os.Mkdir(st, 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	p, sha, k := policyFixture(t, dir, now)
	seedFixtureFloor(t, st, sha)
	signedReader(t, dir, p, k, sha, 1, now.Add(-time.Second), now.Add(time.Minute), standingmark.Reader, "active")
	exact, e := os.ReadFile(leasePath)
	if e != nil {
		t.Fatal(e)
	}
	r, e := openReader(path, leasePath, st, sha)
	if e != nil {
		t.Fatal(e)
	}
	h := &Reader{core: r}
	defer h.Close()
	clock := now
	calls := 0
	r.now = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	frame := rawMark(now.UnixMilli(), quote, "7.5")
	r.fetch = func(context.Context) ([]byte, error) { calls++; return frame, nil }
	obs, e := h.ObserveWithLease(t.Context())
	m, raw, ok := obs.Exact()
	if e != nil || !ok || !bytes.Equal(raw, exact) || m.RawFrameSHA256 != digest(frame) || m.ReadAtMillis != r.lastWallMS || r.floor.state.MarkDigest != m.RawFrameSHA256 || calls != 1 {
		t.Fatal("native proof not exact same final durable observation", e)
	}
	raw[0] ^= 1
	_, raw, _ = obs.Exact()
	if !bytes.Equal(raw, exact) {
		t.Fatal("mutable returned lease")
	}
	if _, e = json.Marshal(obs); e == nil {
		t.Fatal("native proof serializable")
	}
	if again, e := h.ObserveWithLease(t.Context()); again != nil || e != nil || calls != 2 {
		t.Fatal("duplicate returned native proof", e)
	}
	// Claims remain identical, but native proof must be the same actual raw
	// envelope at first/post-read/final checks. The old CLI stays unchanged.
	frame = rawMark(clock.UnixMilli(), quote, "7.6")
	r.fetch = func(context.Context) ([]byte, error) {
		calls++
		writeFixture(t, leasePath, append(bytes.Clone(exact), '\n'))
		return frame, nil
	}
	if x, e := h.ObserveWithLease(t.Context()); x != nil || !errors.Is(e, errReadWithheld) || r.floor.state.MarkDigest == digest(frame) {
		t.Fatal("changed envelope authorized native mark", e)
	}
	frame = rawMark(clock.UnixMilli(), quote, "7.7")
	r.fetch = func(context.Context) ([]byte, error) { calls++; writeFixture(t, leasePath, exact); return frame, nil }
	if x, e := h.Observe(t.Context()); x == nil || e != nil {
		t.Fatal("existing claims-only reader changed", e)
	}
	writeFixture(t, leasePath, append(bytes.Clone(exact), bytes.Repeat([]byte(" "), 9000)...))
	before := calls
	if x, e := h.ObserveWithLease(t.Context()); x != nil || e == nil || calls != before {
		t.Fatal("oversized proof allowed a read", e)
	}
}
