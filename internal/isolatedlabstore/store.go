// Package isolatedlabstore is a disposable, transactional ledger for testing
// isolated bankruptcy and recovery. It is not imported by the live services.
package isolatedlabstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrConflict = errors.New("effect identity already exists with different evidence")
	ErrStale    = errors.New("stream version changed")
	ErrUnfunded = errors.New("transfer would exceed the sender's opening balance")
	ErrInvalid  = errors.New("invalid lab journal request")
	ErrNotFound = errors.New("unknown lab stream")
)

type Transfer struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Atoms int64  `json:"atoms"`
}
type Request struct {
	Stream          string          `json:"stream"`
	EffectID        string          `json:"effectId"`
	IncidentID      string          `json:"incidentId"`
	Evidence        json.RawMessage `json:"evidence"`
	ExpectedVersion int64           `json:"expectedVersion"`
	NextState       json.RawMessage `json:"nextState"`
	Transfers       []Transfer      `json:"transfers"`
	// ConsumeProofIDs are trusted economic-identity claims such as
	// "normal-fill:execution-1" or "recovery-funding:reserve-2". IDs
	// are globally single-use, including across streams and revisions.
	ConsumeProofIDs []string `json:"consumeProofIds,omitempty"`
}
type Result struct {
	Version  int64
	Replayed bool
}
type Snapshot struct {
	Version  int64
	State    json.RawMessage
	Balances map[string]int64
}
type Store struct{ pool *pgxpool.Pool }

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,127}$`)
var databaseName = regexp.MustCompile(`^bitdx_isolated_lab_[a-z0-9_]{1,42}$`)

const schema = `
CREATE TABLE IF NOT EXISTS lab_streams (
  id text PRIMARY KEY, version bigint NOT NULL CHECK (version >= 0), state json NOT NULL
);
CREATE TABLE IF NOT EXISTS lab_balances (
  stream_id text NOT NULL REFERENCES lab_streams(id),
  account text NOT NULL, atoms bigint NOT NULL CHECK (atoms >= 0),
  PRIMARY KEY (stream_id, account)
);
CREATE TABLE IF NOT EXISTS lab_incidents (
  id text PRIMARY KEY, stream_id text NOT NULL REFERENCES lab_streams(id),
  UNIQUE (id, stream_id)
);
CREATE TABLE IF NOT EXISTS lab_effects (
  id text PRIMARY KEY,
  stream_id text NOT NULL REFERENCES lab_streams(id),
  incident_id text NOT NULL,
  version bigint NOT NULL CHECK (version > 0), evidence bytea NOT NULL,
  UNIQUE(stream_id, version), UNIQUE (id, stream_id),
  FOREIGN KEY (incident_id, stream_id) REFERENCES lab_incidents(id, stream_id)
);
CREATE TABLE IF NOT EXISTS lab_proof_claims (
  proof_id text PRIMARY KEY,
  effect_id text NOT NULL,
  stream_id text NOT NULL,
  FOREIGN KEY (effect_id, stream_id) REFERENCES lab_effects(id, stream_id)
);
CREATE TABLE IF NOT EXISTS lab_transfers (
  effect_id text NOT NULL,
  stream_id text NOT NULL,
  ordinal integer NOT NULL,
  from_account text NOT NULL, to_account text NOT NULL,
  atoms bigint NOT NULL CHECK (atoms > 0),
  CHECK (from_account <> to_account),
  PRIMARY KEY (effect_id, ordinal),
  FOREIGN KEY (effect_id, stream_id) REFERENCES lab_effects(id, stream_id),
  FOREIGN KEY (stream_id, from_account) REFERENCES lab_balances(stream_id, account),
  FOREIGN KEY (stream_id, to_account) REFERENCES lab_balances(stream_id, account)
);
`

// Open accepts only a dedicated Unix socket in a disposable local directory
// and a test-named database. Neither a hostname nor connection fallback is
// allowed. The caller owns the pool lifetime.
func Open(ctx context.Context, pool *pgxpool.Pool) (*Store, error) {
	if pool == nil || !safeConfig(pool.Config().ConnConfig) {
		return nil, fmt.Errorf("%w: requires a dedicated local lab socket and database", ErrInvalid)
	}
	var actual string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&actual); err != nil {
		return nil, err
	}
	if actual != pool.Config().ConnConfig.Database {
		return nil, ErrInvalid
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(918070160501)"); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, schema, pgx.QueryExecModeSimpleProtocol); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &Store{pool}, nil
}

func safeConfig(cfg *pgx.ConnConfig) bool {
	if cfg == nil || !databaseName.MatchString(cfg.Database) || len(cfg.Fallbacks) != 0 {
		return false
	}
	host := filepath.Clean(cfg.Host)
	parent := filepath.Dir(host)
	return cfg.Host == host && (parent == "/tmp" || parent == "/private/tmp") &&
		strings.HasPrefix(filepath.Base(host), "bitdx-isolated-lab-") &&
		len(filepath.Base(host)) > len("bitdx-isolated-lab-")
}

// Seed creates a stream and its declared opening reserves exactly once. It
// never resets or tops up an existing stream.
func (s *Store) Seed(ctx context.Context, stream string, state json.RawMessage, balances map[string]int64) error {
	if !validID.MatchString(stream) || len(balances) == 0 {
		return ErrInvalid
	}
	canon, err := canonicalObject(state)
	if err != nil {
		return err
	}
	for id, atoms := range balances {
		if !validID.MatchString(id) || atoms < 0 {
			return ErrInvalid
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	row, err := tx.Exec(ctx, "INSERT INTO lab_streams VALUES ($1, 0, $2::json) ON CONFLICT DO NOTHING", stream, string(canon))
	if err != nil {
		return err
	}
	if row.RowsAffected() != 1 {
		return ErrConflict
	}
	for id, atoms := range balances {
		if _, err := tx.Exec(ctx, "INSERT INTO lab_balances VALUES ($1,$2,$3)", stream, id, atoms); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Load returns an atomic, repeatable read of the stream and all its balances.
func (s *Store) Load(ctx context.Context, stream string) (Snapshot, error) {
	if !validID.MatchString(stream) {
		return Snapshot{}, ErrInvalid
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback(ctx)
	var out Snapshot
	err = tx.QueryRow(ctx, "SELECT version,state FROM lab_streams WHERE id=$1", stream).Scan(&out.Version, &out.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return Snapshot{}, ErrNotFound
	}
	if err != nil {
		return Snapshot{}, err
	}
	out.Balances, err = balances(ctx, tx, stream)
	if err != nil {
		return Snapshot{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

// Apply commits the already-validated state transition, ledger legs and
// immutable evidence in one transaction. A retry after ambiguous commit yields
// the original successful version without another debit or credit. Callers
// remain responsible for binding NextState to trusted market/economic inputs.
func (s *Store) Apply(ctx context.Context, req Request) (Result, error) {
	req, proof, err := canonicalRequest(req)
	if err != nil {
		return Result{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback(ctx)
	var version int64
	err = tx.QueryRow(ctx, "SELECT version FROM lab_streams WHERE id=$1 FOR UPDATE", req.Stream).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{}, ErrNotFound
	}
	if err != nil {
		return Result{}, err
	}
	if replay, found, err := findReplay(ctx, tx, req.EffectID, proof); found || err != nil {
		return replay, err
	}
	if version != req.ExpectedVersion {
		return Result{}, ErrStale
	}

	current, err := balances(ctx, tx, req.Stream)
	if err != nil {
		return Result{}, err
	}
	changed, err := funded(current, req.Transfers)
	if err != nil {
		return Result{}, err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO lab_incidents (id,stream_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", req.IncidentID, req.Stream); err != nil {
		return Result{}, err
	}
	var incidentStream string
	if err = tx.QueryRow(ctx, "SELECT stream_id FROM lab_incidents WHERE id=$1", req.IncidentID).Scan(&incidentStream); err != nil {
		return Result{}, err
	}
	if incidentStream != req.Stream {
		return Result{}, ErrConflict
	}
	next := version + 1
	tag, err := tx.Exec(ctx, "INSERT INTO lab_effects VALUES ($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING", req.EffectID, req.Stream, req.IncidentID, next, proof)
	if err != nil {
		return Result{}, err
	}
	if tag.RowsAffected() != 1 {
		replay, _, err := findReplay(ctx, tx, req.EffectID, proof)
		return replay, err
	}
	for _, proofID := range req.ConsumeProofIDs {
		tag, e := tx.Exec(ctx, "INSERT INTO lab_proof_claims VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", proofID, req.EffectID, req.Stream)
		if e != nil {
			return Result{}, e
		}
		if tag.RowsAffected() != 1 {
			return Result{}, ErrConflict
		}
	}
	for id, atoms := range changed {
		if _, err = tx.Exec(ctx, "UPDATE lab_balances SET atoms=$3 WHERE stream_id=$1 AND account=$2", req.Stream, id, atoms); err != nil {
			return Result{}, err
		}
	}
	for i, t := range req.Transfers {
		if _, err = tx.Exec(ctx, "INSERT INTO lab_transfers VALUES ($1,$2,$3,$4,$5,$6)", req.EffectID, req.Stream, i, t.From, t.To, t.Atoms); err != nil {
			return Result{}, err
		}
	}
	if _, err = tx.Exec(ctx, "UPDATE lab_streams SET version=$2,state=$3::json WHERE id=$1", req.Stream, next, string(req.NextState)); err != nil {
		return Result{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Result{}, err
	}
	return Result{Version: next}, nil
}

func findReplay(ctx context.Context, tx pgx.Tx, effect string, proof []byte) (Result, bool, error) {
	var version int64
	var prior []byte
	err := tx.QueryRow(ctx, "SELECT version,evidence FROM lab_effects WHERE id=$1", effect).Scan(&version, &prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, err
	}
	if !bytes.Equal(proof, prior) {
		return Result{}, true, ErrConflict
	}
	return Result{Version: version, Replayed: true}, true, nil
}

func balances(ctx context.Context, tx pgx.Tx, stream string) (map[string]int64, error) {
	rows, err := tx.Query(ctx, "SELECT account,atoms FROM lab_balances WHERE stream_id=$1", stream)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]int64{}
	for rows.Next() {
		var id string
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		result[id] = n
	}
	return result, rows.Err()
}

func funded(opening map[string]int64, transfers []Transfer) (map[string]int64, error) {
	debits, credits := map[string]int64{}, map[string]int64{}
	for _, tr := range transfers {
		from, okFrom := opening[tr.From]
		_, okTo := opening[tr.To]
		if !okFrom || !okTo || tr.Atoms <= 0 || tr.From == tr.To {
			return nil, ErrInvalid
		}
		if tr.Atoms > from-debits[tr.From] {
			return nil, ErrUnfunded
		}
		if tr.Atoms > math.MaxInt64-credits[tr.To] {
			return nil, ErrInvalid
		}
		debits[tr.From] += tr.Atoms
		credits[tr.To] += tr.Atoms
	}
	out := make(map[string]int64, len(debits)+len(credits))
	for id, atoms := range debits {
		out[id] = opening[id] - atoms
	}
	for id, atoms := range credits {
		remaining := opening[id] - debits[id]
		if atoms > math.MaxInt64-remaining {
			return nil, ErrInvalid
		}
		out[id] = remaining + atoms
	}
	return out, nil
}

func canonicalRequest(r Request) (Request, []byte, error) {
	if !validID.MatchString(r.Stream) || !validID.MatchString(r.EffectID) || !validID.MatchString(r.IncidentID) ||
		r.ExpectedVersion < 0 || r.ExpectedVersion == math.MaxInt64 || len(r.Transfers) > 4096 {
		return Request{}, nil, ErrInvalid
	}
	var err error
	r.Evidence, err = canonicalObject(r.Evidence)
	if err != nil {
		return Request{}, nil, err
	}
	r.NextState, err = canonicalObject(r.NextState)
	if err != nil {
		return Request{}, nil, err
	}
	if len(r.Transfers) == 0 {
		r.Transfers = nil
	}
	for _, t := range r.Transfers {
		if !validID.MatchString(t.From) || !validID.MatchString(t.To) || t.From == t.To || t.Atoms <= 0 {
			return Request{}, nil, ErrInvalid
		}
	}
	if len(r.ConsumeProofIDs) > 4096 {
		return Request{}, nil, ErrInvalid
	}
	if len(r.ConsumeProofIDs) > 0 {
		r.ConsumeProofIDs = append([]string(nil), r.ConsumeProofIDs...)
		// A stable acquisition order also avoids deadlocks between
		// effects that claim overlapping proof sets.
		sort.Strings(r.ConsumeProofIDs)
		for i, id := range r.ConsumeProofIDs {
			namespace, unique, ok := strings.Cut(id, ":")
			if !ok || !validID.MatchString(id) || !validID.MatchString(namespace) ||
				!validID.MatchString(unique) || (i > 0 && r.ConsumeProofIDs[i-1] == id) {
				return Request{}, nil, ErrInvalid
			}
		}
	}
	proof, err := json.Marshal(r)
	return r, proof, err
}

func canonicalObject(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	out, err := value(d, 0)
	if err != nil {
		return nil, err
	}
	if _, ok := out.(map[string]any); !ok {
		return nil, ErrInvalid
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	return json.Marshal(out)
}

// Reject duplicate JSON keys, rather than discard conflicting evidence.
func value(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, ErrInvalid
	}
	tok, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	switch tok {
	case json.Delim('{'):
		out := map[string]any{}
		for d.More() {
			key, err := d.Token()
			k, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrInvalid
			}
			if _, seen := out[k]; seen {
				return nil, ErrInvalid
			}
			if out[k], err = value(d, depth+1); err != nil {
				return nil, err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrInvalid
		}
		return out, nil
	case json.Delim('['):
		out := []any{}
		for d.More() {
			child, err := value(d, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, child)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrInvalid
		}
		return out, nil
	case json.Delim('}'), json.Delim(']'):
		return nil, ErrInvalid
	default:
		return tok, nil
	}
}

// ReadEffect returns immutable canonical evidence for one named lab stream.
// Callers must authorize stream access before returning any evidence externally.
func (s *Store) ReadEffect(ctx context.Context, stream, effect string) (Request, Result, error) {
	if !validID.MatchString(stream) || !validID.MatchString(effect) {
		return Request{}, Result{}, ErrInvalid
	}
	var version int64
	var proof []byte
	err := s.pool.QueryRow(ctx, "SELECT version,evidence FROM lab_effects WHERE stream_id=$1 AND id=$2", stream, effect).Scan(&version, &proof)
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, Result{}, ErrNotFound
	}
	if err != nil {
		return Request{}, Result{}, err
	}
	var req Request
	if err = json.Unmarshal(proof, &req); err != nil {
		return Request{}, Result{}, err
	}
	return req, Result{Version: version, Replayed: true}, nil
}
