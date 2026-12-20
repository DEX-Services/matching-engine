//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed trusted_mark_feed_lab.sql
var syntheticTrustedMarkDDL string

const markTestSymbol = "BI2X-BI2XUSD"
const markTestIssuer = "synthetic-mark-fixture"
const markTestEpoch = "test-epoch-1"

type trustedMarkReply struct {
	Symbol     string    `json:"symbol"`
	Issuer     string    `json:"issuer"`
	Epoch      string    `json:"epoch"`
	Sequence   int64     `json:"sequence"`
	MarkPrice  string    `json:"markPrice"`
	ObservedAt time.Time `json:"observedAt"`
}

func trustedMarkFixture(seq int64) trustedMarkReply {
	return trustedMarkReply{markTestSymbol, markTestIssuer, markTestEpoch, seq, "85.12345678", time.Now().UTC().Add(-time.Millisecond).Truncate(time.Microsecond)}
}

func markBody(t *testing.T, v trustedMarkReply) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func syntheticMarkTLS(t *testing.T, h http.Handler) (*httptest.Server, TrustedMarkConfig) {
	t.Helper()
	now := time.Now()
	makeCert := func(spec, signer *x509.Certificate, pub ed25519.PublicKey, pk ed25519.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, spec, signer, pub, pk)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, pk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, pk
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable Mark Feed CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	capub, cakey := key()
	caDER := makeCert(ca, ca, capub, cakey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	root := x509.NewCertPool()
	if !root.AppendCertsFromPEM(caPEM) {
		t.Fatal("test CA unavailable")
	}
	leaf := func(serial int64, purpose x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		info := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Disposable Mark Leaf"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{purpose}, IPAddresses: ips}
		pub, pk := key()
		der := makeCert(info, ca, pub, cakey)
		keyDER, err := x509.MarshalPKCS8PrivateKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	serverPEM, serverPK := leaf(2, x509.ExtKeyUsageServerAuth, []net.IP{net.IPv4(127, 0, 0, 1)})
	cert, err := tls.X509KeyPair(serverPEM, serverPK)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: root}
	server.StartTLS()
	t.Cleanup(server.Close)
	clientPEM, clientPK := leaf(3, x509.ExtKeyUsageClientAuth, nil)
	return server, TrustedMarkConfig{Origin: server.URL, ServerName: "127.0.0.1", Symbol: markTestSymbol, Issuer: markTestIssuer,
		Epoch: markTestEpoch, CACertPEM: caPEM, ClientCertPEM: clientPEM, ClientKeyPEM: clientPK, MaxAge: 2 * time.Second}
}

func TestTrustedMarkTLSAndMalformedAdmission(t *testing.T) {
	ctx := context.Background()
	var consumes int
	var hits atomic.Int64
	var response atomic.Value
	var redirect atomic.Bool
	_, cfg := syntheticMarkTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Method != http.MethodGet || r.URL.Path != TrustedMarkPath ||
			r.URL.RawQuery != "symbol="+markTestSymbol || r.Header.Get("Cache-Control") != "no-store" {
			http.Error(w, "contract mismatch", 400)
			return
		}
		if redirect.Load() {
			w.Header().Set("Location", "/other")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, response.Load().(string))
	}))
	f, err := newTrustedMarkFeed(cfg, func(context.Context, TrustedMark) bool { consumes++; return true })
	if err != nil {
		t.Fatal(err)
	}
	v := trustedMarkFixture(12)
	response.Store(markBody(t, v))
	got, err := f.ReadTrustedMark(ctx, markTestSymbol)
	if err != nil || got.Symbol != markTestSymbol || got.Sequence != 12 || got.MarkPrice.String() != v.MarkPrice ||
		!got.ObservedAt.Equal(v.ObservedAt) || !got.ExpiresAt.Equal(v.ObservedAt.Add(cfg.MaxAge)) || consumes != 1 {
		t.Fatalf("unexpected trusted mark %+v %v, consumes=%d", got, err, consumes)
	}
	for _, tc := range []struct {
		name   string
		modify func(trustedMarkReply) trustedMarkReply
	}{
		{"contract", func(v trustedMarkReply) trustedMarkReply { v.Symbol = "BTC-BI2XUSD"; return v }},
		{"issuer", func(v trustedMarkReply) trustedMarkReply { v.Issuer = "different"; return v }},
		{"epoch", func(v trustedMarkReply) trustedMarkReply { v.Epoch = "different"; return v }},
		{"zero seq", func(v trustedMarkReply) trustedMarkReply { v.Sequence = 0; return v }},
		{"stale", func(v trustedMarkReply) trustedMarkReply { v.ObservedAt = v.ObservedAt.Add(-3 * time.Second); return v }},
		{"future", func(v trustedMarkReply) trustedMarkReply { v.ObservedAt = v.ObservedAt.Add(time.Minute); return v }},
		{"sub-microsecond", func(v trustedMarkReply) trustedMarkReply { v.ObservedAt = v.ObservedAt.Add(time.Nanosecond); return v }},
		{"empty time", func(v trustedMarkReply) trustedMarkReply { v.ObservedAt = time.Time{}; return v }},
		{"zero price", func(v trustedMarkReply) trustedMarkReply { v.MarkPrice = "0"; return v }},
		{"negative price", func(v trustedMarkReply) trustedMarkReply { v.MarkPrice = "-85"; return v }},
		{"fraction overflow", func(v trustedMarkReply) trustedMarkReply { v.MarkPrice = "85.123456789"; return v }},
		{"fixed overflow", func(v trustedMarkReply) trustedMarkReply { v.MarkPrice = "99999999999"; return v }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response.Store(markBody(t, tc.modify(trustedMarkFixture(13))))
			if v, err := f.ReadTrustedMark(ctx, markTestSymbol); v != (TrustedMark{}) || !errors.Is(err, ErrTrustedMarkDenied) {
				t.Fatalf("unexpected permission: %+v %v", v, err)
			}
		})
	}
	b := markBody(t, trustedMarkFixture(14))
	for _, bad := range []string{
		strings.Replace(b, "\"sequence\":14", "\"sequence\":13,\"sequence\":14", 1),
		strings.Replace(b, "\"issuer\"", "\"Issuer\"", 1),
		strings.Replace(b, "\"sequence\":14", "\"sequence\":null", 1),
		strings.Replace(b, "\"markPrice\":\"85.12345678\"", "\"markPrice\":85", 1),
		b + "{}", b + " " + strings.Repeat(" ", 1024), "null", "{",
	} {
		response.Store(bad)
		if _, err := f.ReadTrustedMark(ctx, markTestSymbol); !errors.Is(err, ErrTrustedMarkDenied) {
			t.Fatalf("malformed payload accepted: %v", err)
		}
	}
	before := hits.Load()
	if _, err := f.ReadTrustedMark(ctx, "OTHER-BI2XUSD"); !errors.Is(err, ErrTrustedMarkDenied) || hits.Load() != before {
		t.Fatal("wrong-symbol read contacted publisher")
	}
	redirect.Store(true)
	if _, err := f.ReadTrustedMark(ctx, markTestSymbol); !errors.Is(err, ErrTrustedMarkDenied) || hits.Load() != before+1 {
		t.Fatal("redirect followed or accepted")
	}
	redirect.Store(false)
	_, other := syntheticMarkTLS(t, http.NotFoundHandler())
	for _, bad := range []TrustedMarkConfig{
		func() TrustedMarkConfig { c := cfg; c.CACertPEM = other.CACertPEM; return c }(),
		func() TrustedMarkConfig {
			c := cfg
			c.ClientCertPEM = other.ClientCertPEM
			c.ClientKeyPEM = other.ClientKeyPEM
			return c
		}(),
		func() TrustedMarkConfig {
			c := cfg
			u, _ := url.Parse(c.Origin)
			c.ServerName = "localhost"
			u.Host = net.JoinHostPort(c.ServerName, u.Port())
			c.Origin = u.String()
			return c
		}(),
	} {
		denied, err := newTrustedMarkFeed(bad, f.consume)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := denied.ReadTrustedMark(ctx, markTestSymbol); !errors.Is(err, ErrTrustedMarkDenied) {
			t.Fatalf("unauthorized mTLS accepted: %v", err)
		}
	}
	if consumes != 1 {
		t.Fatalf("rejected payloads touched journal: %d", consumes)
	}
	for _, change := range []func(*TrustedMarkConfig){
		func(c *TrustedMarkConfig) { c.Origin = strings.Replace(c.Origin, "https", "http", 1) },
		func(c *TrustedMarkConfig) { c.Origin += "?redirect=v" },
		func(c *TrustedMarkConfig) { c.Origin += "/untrusted" },
		func(c *TrustedMarkConfig) { c.ServerName = "" },
		func(c *TrustedMarkConfig) { c.Issuer = "" },
		func(c *TrustedMarkConfig) { c.Epoch = "" },
		func(c *TrustedMarkConfig) { c.MaxAge = 31 * time.Second },
		func(c *TrustedMarkConfig) { c.ClientKeyPEM = nil },
	} {
		bad := cfg
		change(&bad)
		if denied, err := newTrustedMarkFeed(bad, f.consume); denied != nil || !errors.Is(err, ErrTrustedMarkDenied) {
			t.Fatal("invalid config accepted")
		}
	}
	if _, err := NewTrustedMarkFeed(cfg, nil); !errors.Is(err, ErrTrustedMarkDenied) {
		t.Fatal("missing journal accepted")
	}
}

func TestTrustedMarkNativeJournal(t *testing.T) {
	dir := os.Getenv("BITDX_TRUSTED_MARK_TEST_DIR")
	dsn := os.Getenv("BITDX_TRUSTED_MARK_TEST_DSN")
	ctl := os.Getenv("BITDX_TRUSTED_MARK_TEST_PGCTL")
	if dir == "" || dsn == "" || ctl == "" {
		t.Skip("requires dedicated trusted mark synthetic Unix PostgreSQL runner")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !strings.HasPrefix(filepath.Base(dir), "bitdx-trusted-mark-") {
		t.Fatal("invalid disposable journal directory")
	}
	c, err := pgxpool.ParseConfig(dsn)
	if err != nil || c.ConnConfig.Host != dir || c.ConnConfig.Database != "trusted_mark_lab" ||
		c.ConnConfig.User != "trusted_mark_fixture" || len(c.ConnConfig.Fallbacks) != 0 || c.ConnConfig.TLSConfig != nil {
		t.Fatal("invalid disposable journal DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	newPool := func(conf *pgxpool.Config) *pgxpool.Pool {
		t.Helper()
		db, err := pgxpool.NewWithConfig(ctx, conf.Copy())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		return db
	}
	owner := newPool(c)
	if _, err = owner.Exec(ctx, syntheticTrustedMarkDDL+`
		CREATE ROLE trusted_mark_reader LOGIN;
		CREATE ROLE trusted_mark_other_reader LOGIN;
        GRANT EXECUTE ON FUNCTION public.consume_futures_v2_trusted_mark(text,text,text,bigint,timestamptz,timestamptz)
            TO trusted_mark_reader, trusted_mark_other_reader;`,
		pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	readonly := c.Copy()
	readonly.ConnConfig.User = "trusted_mark_reader"
	db := newPool(readonly)
	seed := func(issuer, epoch string, active bool) {
		t.Helper()
		if _, err := owner.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal(contract,issuer,epoch,active,reader_role) VALUES($1,$2,$3,$4,'trusted_mark_reader')`,
			markTestSymbol, issuer, epoch, active); err != nil {
			t.Fatal(err)
		}
	}
	seed(markTestIssuer, "inactive", false)
	var response atomic.Value
	_, cfg := syntheticMarkTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, response.Load().(string))
	}))
	makeReader := func(db *pgxpool.Pool, cfg TrustedMarkConfig) *TrustedMarkFeed {
		t.Helper()
		f, err := NewTrustedMarkFeed(cfg, db)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := makeReader(db, cfg)
	read := func(reader *TrustedMarkFeed, v trustedMarkReply, allowed bool) {
		t.Helper()
		response.Store(markBody(t, v))
		got, err := reader.ReadTrustedMark(ctx, markTestSymbol)
		if allowed {
			if err != nil || got.Sequence != v.Sequence || got.Epoch != v.Epoch {
				t.Fatalf("valid sequence did not return: %+v %v", got, err)
			}
		} else if got != (TrustedMark{}) || !errors.Is(err, ErrTrustedMarkDenied) {
			t.Fatalf("invalid sequence returned: %+v %v", got, err)
		}
	}
	read(f, trustedMarkFixture(1), false) // no matching active row
	fInactive := cfg
	fInactive.Epoch = "inactive"
	inactive := trustedMarkFixture(1)
	inactive.Epoch = "inactive"
	read(makeReader(db, fInactive), inactive, false)
	seed(markTestIssuer, markTestEpoch, true)
	first := trustedMarkFixture(9)
	unassigned := readonly.Copy()
	unassigned.ConnConfig.User = "trusted_mark_other_reader"
	read(makeReader(newPool(unassigned), cfg), first, false)
	read(f, first, true)
	read(f, first, false)
	read(f, trustedMarkFixture(8), false)
	older := trustedMarkFixture(10)
	older.ObservedAt = first.ObservedAt.Add(-time.Millisecond)
	read(f, older, false)
	if _, err = db.Exec(ctx, `UPDATE public.futures_v2_trusted_mark_journal SET last_sequence=0,last_observed_at=NULL`); err == nil {
		t.Fatal("runtime role reset the replay cursor")
	}
	var admitted bool
	if err = db.QueryRow(ctx, `SELECT public.consume_futures_v2_trusted_mark($1,$2,$3,$4,$5,$6)`,
		markTestSymbol, markTestIssuer, markTestEpoch, int64(8), first.ObservedAt, first.ObservedAt.Add(time.Minute)).Scan(&admitted); err != nil || admitted {
		t.Fatalf("authorized connector reset or extended the cursor via definer function: %v, %v", admitted, err)
	}
	if _, err = db.Exec(ctx, `UPDATE public.futures_v2_trusted_mark_journal SET active=false`); err == nil {
		t.Fatal("runtime role altered authority")
	}
	if _, err = db.Exec(ctx, `DELETE FROM public.futures_v2_trusted_mark_journal`); err == nil {
		t.Fatal("runtime role deleted durable replay protection")
	}
	// Explicit immediate shutdown exercises crash recovery of the admitted
	// sequence, not a graceful filesystem flush or an in-memory reconnect.
	db.Close()
	owner.Close()
	restart := func(args ...string) {
		t.Helper()
		out, e := exec.CommandContext(ctx, ctl, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("restart synthetic PostgreSQL: %v %s", e, out)
		}
	}
	restart("-D", filepath.Join(dir, "data"), "-m", "immediate", "-w", "stop")
	restart("-D", filepath.Join(dir, "data"), "-l", filepath.Join(dir, "pg.log"), "-w", "start")
	db = newPool(readonly)
	owner = newPool(c)
	f = makeReader(db, cfg)
	// Refresh only the envelope timestamp so replay denial can only come
	// from durable high-water, not the previous timestamp having expired.
	read(f, trustedMarkFixture(9), false)
	read(f, trustedMarkFixture(10), true)
	response.Store(markBody(t, trustedMarkFixture(11)))
	const readers = 12
	var successes atomic.Int32
	var g sync.WaitGroup
	for i := 0; i < readers; i++ {
		g.Add(1)
		go func() {
			defer g.Done()
			if _, err := f.ReadTrustedMark(ctx, markTestSymbol); err == nil {
				successes.Add(1)
			}
		}()
	}
	g.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent identical mark admitted %d times", successes.Load())
	}
	// Scope changes are operator-only. A new epoch may start from 1
	// without reviving authorization for the original configured client.
	if _, err = owner.Exec(ctx, `UPDATE public.futures_v2_trusted_mark_journal SET active=false WHERE contract=$1`, markTestSymbol); err != nil {
		t.Fatal(err)
	}
	seed(markTestIssuer, "next", true)
	read(f, trustedMarkFixture(12), false)
	cfg.Epoch = "next"
	next := trustedMarkFixture(1)
	next.Epoch = "next"
	read(makeReader(db, cfg), next, true)
	db.Close()
	next.Sequence = 2
	read(makeReader(db, cfg), next, false) // no silent fallback on journal outage
}
