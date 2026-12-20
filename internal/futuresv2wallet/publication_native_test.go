//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type nativePublicationStore struct {
	pool       *pgxpool.Pool
	crash      bool
	reconciled int
}

func (s *nativePublicationStore) authorized(ctx context.Context, g PublicationGrant) (pgx.Tx, error) {
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	key := sha256.Sum256([]byte(g.Credential))
	var valid bool
	e = tx.QueryRow(ctx, "SELECT matcher_pub_fixture.lock_grant($1,$2,$3,$4,$5,$6,$7,$8,$9)",
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch, g.Publisher, g.ApprovalID, g.Generation,
		g.Sequence, g.SnapshotSHA256, hex.EncodeToString(key[:])).Scan(&valid)
	if e != nil || !valid {
		_ = tx.Rollback(ctx)
		return nil, ErrAuthority
	}
	return tx, nil
}

func nativePublicationLoad(ctx context.Context, tx pgx.Tx, g PublicationGrant) (h PublicationHead, e error) {
	var raw []byte
	e = tx.QueryRow(ctx, `SELECT head FROM matcher_pub_fixture.cursor WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3`,
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return h, nil
	}
	if e != nil || json.Unmarshal(raw, &h) != nil {
		return PublicationHead{}, ErrAuthority
	}
	return h, nil
}

func (s *nativePublicationStore) Load(ctx context.Context, g PublicationGrant) (PublicationHead, error) {
	tx, e := s.authorized(ctx, g)
	if e != nil {
		return PublicationHead{}, e
	}
	defer tx.Rollback(ctx)
	return nativePublicationLoad(ctx, tx, g)
}

func (s *nativePublicationStore) CompareAndSet(ctx context.Context, g PublicationGrant, old, next PublicationHead) error {
	tx, e := s.authorized(ctx, g)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	current, e := nativePublicationLoad(ctx, tx, g)
	if e != nil || !testPublicationHeadEqual(current, old) || next.Sequence != g.Sequence || next.SnapshotSHA256 != g.SnapshotSHA256 {
		return ErrAuthority
	}
	var inbox, canonical int
	if e = tx.QueryRow(ctx, `SELECT
	  (SELECT count(*) FROM matcher_pub_fixture.receiver_inbox WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3),
	  (SELECT count(*) FROM matcher_pub_fixture.canonical_references WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3)`,
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch).Scan(&inbox, &canonical); e != nil ||
		inbox != len(next.Delivered) || inbox != canonical {
		return ErrAuthority
	}
	for _, r := range next.Delivered {
		var digest string
		if r.Stream != g.Stream || tx.QueryRow(ctx, `SELECT digest FROM matcher_pub_fixture.receiver_inbox
		  WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3 AND effect=$4`,
			g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch, r.EffectID).Scan(&digest) != nil || digest != r.Digest() {
			return ErrAuthority
		}
	}
	raw, e := json.Marshal(next)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO matcher_pub_fixture.cursor(symbol,release_ref,release_epoch,head) VALUES($1,$2,$3,$4)
	 ON CONFLICT(symbol,release_ref,release_epoch) DO UPDATE SET head=EXCLUDED.head`, g.Stream.Symbol, g.Stream.ReleaseRef,
		g.Stream.ReleaseEpoch, raw)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (s *nativePublicationStore) ReceiveOnce(ctx context.Context, g PublicationGrant, r PublicationReference) (PublicationAck, error) {
	tx, e := s.authorized(ctx, g)
	if e != nil {
		return PublicationAck{}, e
	}
	defer tx.Rollback(ctx)
	var exists bool
	e = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM matcher_pub_fixture.canonical_references WHERE
	 symbol=$1 AND release_ref=$2 AND release_epoch=$3 AND effect_id=$4 AND trade_id=$5
	 AND encode(candidate_digest,'hex')=$6 AND encode(command_digest,'hex')=$7 AND kind=$8)`,
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch, r.EffectID, r.TradeID, r.CandidateSHA256, r.CommandSHA256, r.Kind).Scan(&exists)
	if e != nil || !exists || r.Stream != g.Stream {
		return PublicationAck{}, ErrAuthority
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return PublicationAck{}, e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO matcher_pub_fixture.receiver_inbox VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch, r.EffectID, r.TradeID, r.Digest(), raw)
	var d string
	if e != nil || tx.QueryRow(ctx, `SELECT digest FROM matcher_pub_fixture.receiver_inbox
	 WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3 AND effect=$4 AND trade=$5 AND reference=$6::jsonb`,
		g.Stream.Symbol, g.Stream.ReleaseRef, g.Stream.ReleaseEpoch, r.EffectID, r.TradeID, raw).Scan(&d) != nil || d != r.Digest() {
		return PublicationAck{}, ErrAuthority
	}
	if e = tx.Commit(ctx); e != nil {
		return PublicationAck{}, e
	}
	if s.crash {
		// Terminate this private test process after native COMMIT and before
		// it can return an ACK or write a cursor. Never used by standard code.
		fmt.Println("Native receiver committed one signed wallet reference; relay exits before ACK")
		os.Exit(77)
	}
	if tag.RowsAffected() == 0 {
		s.reconciled++
	}
	return PublicationAck{ReferenceSHA256: d, DurablyCommitted: true}, nil
}

func TestStandardWalletPublicationNativeProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_RECOVERY_INTEROP_DIR")
	if dir == "" {
		t.Skip("private signed native publication fixture only")
	}
	owned := func(st os.FileInfo, mode os.FileMode) bool {
		meta, ok := st.Sys().(*syscall.Stat_t)
		return ok && int(meta.Uid) == os.Geteuid() && st.Mode().Perm() == mode
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") || !st.IsDir() || !owned(st, 0700) {
		t.Fatal("not an owned fixture")
	}
	read := func(name string) []byte {
		t.Helper()
		p := filepath.Join(dir, name)
		st, e := os.Lstat(p)
		if e != nil || !st.Mode().IsRegular() || !owned(st, 0600) || st.Size() > 32_000 {
			t.Fatal("invalid owned publication fixture file")
		}
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal("fixture data unavailable")
		}
		return b
	}
	if string(read("marker")) != "BITDX_STANDARD_RECOVERY_WALLET_INTEROP_V1\n" {
		t.Fatal("fixture marker mismatch")
	}
	// Both files are produced by the native isolated backend test overlay.
	var cfg struct {
		Origin, WalletURI, WriterURI, Symbol, Writer, LeaseToken string
		Epoch                                                    int64
		Pin                                                      RecoveryExpectation
		ExpectedOrders                                           int
	}
	var p struct {
		SocketDir  string
		Port       uint16
		Phase      string
		Grant, Old PublicationGrant
	}
	load := func(file string, into any) {
		t.Helper()
		d := json.NewDecoder(bytes.NewReader(read(file)))
		d.DisallowUnknownFields()
		if d.Decode(into) != nil || d.Decode(new(any)) != io.EOF {
			t.Fatal("invalid test fixture configuration")
		}
	}
	load("recovery-probe.json", &cfg)
	load("publication-probe.json", &p)
	u, e := url.Parse(cfg.Origin)
	root, re := filepath.EvalSymlinks(p.SocketDir)
	if e != nil || re != nil || !strings.HasPrefix(filepath.Base(root), "bitdx-canonical-treasury-native-") ||
		(filepath.Dir(root) != "/tmp" && filepath.Dir(root) != "/private/tmp") ||
		u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(cfg.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(cfg.WriterURI, "spiffe://fixture.local/") ||
		p.Port == 0 || p.Phase != "initial" && p.Phase != "reopen" {
		t.Fatal("publication probe requires isolated wallet and PostgreSQL fixture")
	}
	httpClient, e := NewClient(Config{Origin: cfg.Origin, ServerName: "127.0.0.1", WalletURI: cfg.WalletURI, WriterURI: cfg.WriterURI,
		Symbol: cfg.Symbol, Writer: cfg.Writer, ServerCAPEM: read("wallet-ca.pem"), WriterCertPEM: read("writer-cert.pem"), WriterKeyPEM: read("writer-key.pem")})
	if e != nil {
		t.Fatal(e)
	}
	defer httpClient.Close()
	lease, e := NewLease(cfg.Symbol, cfg.Writer, cfg.Epoch, cfg.LeaseToken)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	snapshot, e := httpClient.ReadRecovery(ctx, lease, cfg.Pin)
	if e != nil || snapshot.publication == nil || len(snapshot.publication.refs) != 1 || snapshot.publication.refs[0].TradeID != "fixture-recovery-trade" {
		t.Fatal("not the actual signed and committed scoped wallet event", e)
	}

	pc, e := pgxpool.ParseConfig("sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	pc.ConnConfig.Host, pc.ConnConfig.Port, pc.ConnConfig.Database = root, p.Port, "bitdx_canonical_treasury_fixture"
	pc.ConnConfig.User, pc.ConnConfig.Password, pc.ConnConfig.Fallbacks = "bitdx_fixture_outbox_delivery", "", nil
	pool, e := pgxpool.NewWithConfig(ctx, pc)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	var dataDir, user string
	if e = pool.QueryRow(ctx, "SELECT matcher_pub_fixture.data_root(),current_user").Scan(&dataDir, &user); e != nil ||
		user != "bitdx_fixture_outbox_delivery" {
		t.Fatal("separate publication fixture role unavailable", e)
	}
	database, e := filepath.EvalSymlinks(dataDir)
	if e != nil || database != filepath.Join(root, "data") {
		t.Fatal("refusing to touch a PostgreSQL cluster outside the owned temporary fixture")
	}

	store := &nativePublicationStore{pool: pool, crash: p.Phase == "initial"}
	seen, e := store.Load(ctx, p.Grant)
	if e != nil || seen.Sequence != 0 {
		t.Fatal("an unconfirmed receiver result advanced persisted cursor", e)
	}
	r := snapshot.publication.refs[0]
	forged := r
	forged.CommandSHA256 = strings.Repeat("d", 64)
	wrongGrant := p.Grant
	wrongGrant.Credential = strings.Repeat("e", 48)
	if _, e := store.ReceiveOnce(ctx, wrongGrant, r); !errors.Is(e, ErrAuthority) {
		t.Fatal("unsigned separate publisher grant authorized native delivery", e)
	}
	if _, e := store.ReceiveOnce(ctx, p.Grant, forged); !errors.Is(e, ErrAuthority) {
		t.Fatal("noncanonical signed-outbox reference reached the native inbox", e)
	}
	if p.Phase == "reopen" {
		if _, e = store.ReceiveOnce(ctx, p.Old, r); !errors.Is(e, ErrAuthority) {
			t.Fatal("old publication generation retained authority after renewal", e)
		}
	}
	head, e := ReconcilePublication(ctx, snapshot, p.Grant, store, store)
	if p.Phase == "initial" {
		t.Fatal("expected hard relay stop after native receiver COMMIT and before ACK", e)
	}
	if e != nil || head.Sequence != 4 || len(head.Delivered) != 1 || head.Delivered[0] != r || store.reconciled != 1 {
		t.Fatalf("cold relay did not recover original receipt then advance exact cursor: %+v %v", head, e)
	}
	if _, e = ReconcilePublication(ctx, snapshot, p.Grant, store, store); e != nil || store.reconciled != 1 {
		t.Fatal("already-confirmed cursor performed another receiver write", e)
	}
	var rows int
	if e = pool.QueryRow(ctx, "SELECT count(*) FROM matcher_pub_fixture.receiver_inbox").Scan(&rows); e != nil || rows != 1 {
		t.Fatal("expected one durable logical reference across both relay processes and PostgreSQL restart", e)
	}
	t.Log("cold authorized relay reconciled one existing canonical wallet outbox reference to cursor 4; no duplicate, old grant revoked")
}
