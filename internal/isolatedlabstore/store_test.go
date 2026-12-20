package isolatedlabstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestConfigNeverTargetsExistingOrNetworkDatabase(t *testing.T) {
	for _, row := range []struct {
		host, db string
		ok       bool
	}{
		{"localhost", "bitdx_isolated_lab_test", false},
		{"127.0.0.1", "bitdx_isolated_lab_test", false},
		{"/tmp", "bitdx_isolated_lab_test", false},
		{"/tmp/bitdx-isolated-lab-t", "dexdb", false},
		{"/tmp/bitdx-isolated-lab-t/../unsafe", "bitdx_isolated_lab_test", false},
		{"/tmp/bitdx-isolated-lab-t", "bitdx_isolated_lab_test", true},
		{"/private/tmp/bitdx-isolated-lab-t", "bitdx_isolated_lab_test", true},
	} {
		cfg, err := pgx.ParseConfig("postgres://synthetic@localhost/postgres?sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Host, cfg.Database = row.host, row.db
		if safeConfig(cfg) != row.ok {
			t.Errorf("safeConfig(%q,%q) != %v", row.host, row.db, row.ok)
		}
	}
}

func TestCanonicalStrictExactAtoms(t *testing.T) {
	x, e := canonicalObject(json.RawMessage(`{"z":9007199254740993,"a":{"v":"1"}}`))
	if e != nil || string(x) != `{"a":{"v":"1"},"z":9007199254740993}` {
		t.Fatalf("canonical: %s: %v", x, e)
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":[{"b":1,"b":2}]}`, `{"x":1} null`, `null`, `[]`, `{"x": "`} {
		if _, e := canonicalObject(json.RawMessage(bad)); !errors.Is(e, ErrInvalid) {
			t.Errorf("accepted invalid JSON %s: %v", bad, e)
		}
	}
}

func TestFundedNoPrincipalReuseOrOverflow(t *testing.T) {
	start := map[string]int64{"owner": 10, "clearing": 0, "winner": math.MaxInt64}
	for _, tc := range []struct {
		tr   []Transfer
		want error
	}{
		{[]Transfer{{"owner", "clearing", 10}, {"clearing", "winner", 1}}, ErrUnfunded},
		{[]Transfer{{"owner", "winner", 1}}, ErrInvalid},
		{[]Transfer{{"owner", "clearing", 1}, {"owner", "clearing", 10}}, ErrUnfunded},
		{[]Transfer{{"owner", "unknown", 1}}, ErrInvalid},
		{[]Transfer{{"owner", "clearing", 10}}, nil},
	} {
		got, e := funded(start, tc.tr)
		if !errors.Is(e, tc.want) {
			t.Fatalf("funded(%v)=%v", tc.tr, e)
		}
		if e == nil && (got["owner"] != 0 || got["clearing"] != 10) {
			t.Fatalf("not conserved: %v", got)
		}
		if start["owner"] != 10 || start["clearing"] != 0 {
			t.Fatal("opening mutated")
		}
	}
}

func TestPostgresCrashReplayAtomicityAndIsolation(t *testing.T) {
	dsn := os.Getenv("DEX_ISOLATED_LAB_PG_URL")
	if dsn == "" {
		t.Skip("requires disposable DEX_ISOLATED_LAB_PG_URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connect := func() (*pgxpool.Pool, *Store) {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		s, err := Open(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		return pool, s
	}
	pool, s := connect()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	stream := "laboratory-" + hex.EncodeToString(suffix[:])
	other := stream + "-other"
	start := json.RawMessage(`{"state":"reserved"}`)
	funding := map[string]int64{"payer": 120, "recipient": 0, "treasury": 0, "unfunded": 0}
	for _, id := range []string{stream, other} {
		if err := s.Seed(ctx, id, start, funding); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Seed(ctx, stream, start, map[string]int64{"payer": 999}); !errors.Is(err, ErrConflict) {
		t.Fatalf("genesis re-seed: %v", err)
	}
	req := Request{Stream: stream, EffectID: stream + "-effect", IncidentID: stream + "-incident", Evidence: json.RawMessage(`{"capAtoms":20,"fresh":true}`), NextState: json.RawMessage(`{"state":"closed"}`), Transfers: []Transfer{{"payer", "recipient", 100}, {"payer", "treasury", 20}}}

	req.ConsumeProofIDs = []string{"recovery-funding:" + stream, "normal-fill:" + stream}
	unfunded := req
	unfunded.Transfers = []Transfer{{"payer", "recipient", 100}, {"unfunded", "treasury", 20}}
	if _, err := s.Apply(ctx, unfunded); !errors.Is(err, ErrUnfunded) {
		t.Fatalf("unfunded effect not refused: %v", err)
	}
	if _, _, err := s.ReadEffect(ctx, stream, req.EffectID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed effect persisted: %v", err)
	}
	if snap, err := s.Load(ctx, stream); err != nil || snap.Version != 0 || snap.Balances["payer"] != 120 || snap.Balances["recipient"] != 0 {
		t.Fatalf("atomic rejection: %+v, %v", snap, err)
	}
	// Force a database error on the second leg, AFTER the event, all
	// balance updates and the first ledger leg were attempted.
	trigger := "fault_" + hex.EncodeToString(suffix[:])
	failureDDL := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.effect_id = '%s' AND NEW.ordinal = 1 THEN
				RAISE EXCEPTION 'synthetic second-leg failure';
			END IF;
			RETURN NEW;
		END; $$;
		CREATE TRIGGER %s BEFORE INSERT ON lab_transfers FOR EACH ROW EXECUTE FUNCTION %s();`,
		trigger, req.EffectID, trigger, trigger)
	if _, e := pool.Exec(ctx, failureDDL, pgx.QueryExecModeSimpleProtocol); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Apply(ctx, req); e == nil {
		t.Fatal("injected second-leg failure accepted")
	}
	if _, _, e := s.ReadEffect(ctx, stream, req.EffectID); !errors.Is(e, ErrNotFound) {
		t.Fatalf("event survived transaction abort: %v", e)
	}
	if snap, e := s.Load(ctx, stream); e != nil || snap.Version != 0 || snap.Balances["payer"] != 120 || snap.Balances["recipient"] != 0 || snap.Balances["treasury"] != 0 {
		t.Fatalf("partial SQL failure leaked ledger/positions: %+v %v", snap, e)
	}
	if _, e := pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER %s ON lab_transfers; DROP FUNCTION %s();", trigger, trigger), pgx.QueryExecModeSimpleProtocol); e != nil {
		t.Fatal(e)
	}
	got, err := s.Apply(ctx, req)
	if err != nil || got.Version != 1 || got.Replayed {
		t.Fatalf("first apply: %v,%v", got, err)
	}
	// No response to the business caller: simulate its ambiguous acknowledgement
	// by discarding the store/pool. When the harness owns the database it also
	// immediately crashes and restarts the real disposable server.
	host := pool.Config().ConnConfig.Host
	pool.Close()
	if pgctl := os.Getenv("DEX_ISOLATED_LAB_TEST_PGCTL"); pgctl != "" {
		data := filepath.Join(host, "data")
		if _, e := os.Stat(filepath.Join(data, "PG_VERSION")); e != nil {
			t.Fatal("restart refused: missing isolated cluster data directory")
		}
		if b, e := exec.CommandContext(ctx, pgctl, "-D", data, "-l", filepath.Join(host, "pg.log"), "-m", "immediate", "-w", "restart").CombinedOutput(); e != nil {
			t.Fatalf("disposable PostgreSQL crash/restart: %v %s", e, b)
		}
	}
	pool, s = connect()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			retry := req
			retry.ConsumeProofIDs = []string{req.ConsumeProofIDs[1], req.ConsumeProofIDs[0]}
			retry.Evidence = json.RawMessage(`{ "fresh":true, "capAtoms":20 }`)
			r, e := s.Apply(ctx, retry)
			if e != nil || r.Version != 1 || !r.Replayed {
				t.Errorf("idempotent replay: %v,%v", r, e)
			}
		}()
	}
	wg.Wait()
	changed := req
	changed.Transfers = append([]Transfer(nil), req.Transfers...)
	changed.Transfers[0].Atoms--
	if _, e := s.Apply(ctx, changed); !errors.Is(e, ErrConflict) {
		t.Fatalf("changed effect accepted: %v", e)
	}
	cross := req
	cross.Stream = other
	if _, e := s.Apply(ctx, cross); !errors.Is(e, ErrConflict) {
		t.Fatalf("cross-stream duplicate accepted: %v", e)
	}
	cross.EffectID = other + "-effect"
	if _, e := s.Apply(ctx, cross); !errors.Is(e, ErrConflict) {
		t.Fatalf("cross-stream incident accepted: %v", e)
	}
	// Independently supplied effect and incident IDs cannot spend the
	// same economic proof a second time, even in a different stream.
	cross.IncidentID = other + "-incident"
	if _, e := s.Apply(ctx, cross); !errors.Is(e, ErrConflict) {
		t.Fatalf("cross-stream proof accepted: %v", e)
	}
	within := req
	within.ExpectedVersion = 1
	within.EffectID = stream + "-another"
	within.Transfers = nil
	if _, e := s.Apply(ctx, within); !errors.Is(e, ErrConflict) {
		t.Fatalf("same-stream proof accepted: %v", e)
	}
	if _, _, e := s.ReadEffect(ctx, other, cross.EffectID); !errors.Is(e, ErrNotFound) {
		t.Fatalf("failed proof attempt booked: %v", e)
	}
	if shadow, e := s.Load(ctx, other); e != nil || shadow.Version != 0 || shadow.Balances["payer"] != 120 || shadow.Balances["recipient"] != 0 {
		t.Fatalf("proof reuse moved money: %+v %v", shadow, e)
	}
	if _, _, e := s.ReadEffect(ctx, other, req.EffectID); !errors.Is(e, ErrNotFound) {
		t.Fatalf("cross-stream evidence leaked: %v", e)
	}
	stale := req
	stale.EffectID = stream + "-different"
	if _, e := s.Apply(ctx, stale); !errors.Is(e, ErrStale) {
		t.Fatalf("stale version accepted: %v", e)
	}
	snap, e := s.Load(ctx, stream)
	if e != nil || snap.Version != 1 || string(snap.State) != `{"state":"closed"}` || snap.Balances["payer"] != 0 || snap.Balances["treasury"] != 20 || snap.Balances["recipient"] != 100 {
		t.Fatalf("durable final snapshot: %+v,%v", snap, e)
	}
	immutable, rr, e := s.ReadEffect(ctx, stream, req.EffectID)
	if e != nil || rr.Version != 1 || len(immutable.Transfers) != 2 || immutable.IncidentID != req.IncidentID {
		t.Fatalf("immutable evidence: %+v %+v %v", immutable, rr, e)
	}
	var claims int
	if e = pool.QueryRow(ctx, "SELECT count(*) FROM lab_proof_claims WHERE stream_id=$1", stream).Scan(&claims); e != nil || claims != 2 {
		t.Fatalf("wrong durable claim count: %d, %v", claims, e)
	}
	var effects, transfers int
	if e = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM lab_effects WHERE stream_id=$1),(SELECT count(*) FROM lab_transfers WHERE stream_id=$1)`, stream).Scan(&effects, &transfers); e != nil || effects != 1 || transfers != 2 {
		t.Fatalf("double booking: effects=%d transfers=%d err=%v", effects, transfers, e)
	}
}
