package main

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errEngineRetirementCounts = errors.New("read-only engine retirement counts refused: exact independent closed-writer checkpoint and complete engine-source read required")

//go:embed futures_v2_engine_retirement_counts.sql
var retirementEngineCountsSQL string

type retirementEngineFencePins struct {
	Version   int
	PublicKey []byte
}

type retirementEngineFence struct {
	Version                                             int
	Source, Release, Database, TLSName, Reader, Fence   string
	ReleaseEpoch, LegacyGeneration, FencedUnix, Expires int64
	ExpectedTrackingSinceNS, ExpectedLastFlushNS        int64
	ExpectedSourceHead                                  string
	EngineWriterStopped                                 bool
	Symbols                                             []string
}
type retirementEngineSignedFence struct {
	Fence     retirementEngineFence
	Signature []byte
}

type retirementEngineCount struct {
	Symbol                      string `json:"symbol"`
	WorkingOrders               int64  `json:"workingOrders"`
	ConditionalOrders           int64  `json:"conditionalOrders"`
	OpenPositions               int64  `json:"openPositions"`
	LiquidationPending          int64  `json:"liquidationPending"`
	MissingSettledFills         int64  `json:"missingSettledFills"`
	UnresolvedEngineJournal     int64  `json:"unresolvedEngineJournal"`
	UnresolvedClientSubmissions int64  `json:"unresolvedClientSubmissions"`
}

type retirementEngineCheckpoint struct {
	Generation, TrackingSinceNS, LastFlushNS int64
}

type retirementEngineCountExport struct {
	Version                    int
	Source, Release, Fence     string
	ReleaseEpoch               int64
	Checkpoint                 retirementEngineCheckpoint
	ObservedUnix               int64
	ExpectedAndVerifiedHead    string
	Rows                       []retirementEngineCount
	Unattributed               retirementEngineCount
	Unsigned, EngineSourceOnly bool
	UnverifiedSources          []string
}

func retirementEngineFenceBytes(p retirementEngineFence) []byte {
	b, _ := json.Marshal(p)
	return append([]byte("BITDX_FUTURES_V2_ENGINE_RETIREMENT_COUNT_FENCE_V1\n"), b...)
}

func verifyRetirementEngineFence(pins []byte, independentSHA string, sealed retirementEngineSignedFence, now time.Time) error {
	p := sealed.Fence
	var trusted retirementEngineFencePins
	if !validStandardV2Digest(independentSHA) || standardV2PreflightDigest(pins) != independentSHA ||
		standardV2PreflightDecode(pins, &trusted) != nil || trusted.Version != 1 || !validOperatorPublicKey(trusted.PublicKey) ||
		p.Version != 1 || p.Source != "engine" || !v2DispatchID.MatchString(p.Release) ||
		!v2DispatchID.MatchString(p.Database) || !v2DispatchID.MatchString(p.TLSName) || p.Reader != "bitdx_v1_engine_retirement_reader" ||
		p.ReleaseEpoch < 1 || p.LegacyGeneration < 1 || p.FencedUnix <= 0 || p.FencedUnix > now.Unix() ||
		p.Expires <= now.Unix() || p.Expires-p.FencedUnix > 300 || p.ExpectedTrackingSinceNS <= 0 ||
		p.ExpectedLastFlushNS < p.ExpectedTrackingSinceNS || p.ExpectedLastFlushNS/1_000_000_000 > p.FencedUnix ||
		!validStandardV2Digest(p.Fence) || !validStandardV2Digest(p.ExpectedSourceHead) || !p.EngineWriterStopped ||
		!slices.Equal(p.Symbols, retirementContractCatalog()) ||
		!ed25519.Verify(trusted.PublicKey, retirementEngineFenceBytes(p), sealed.Signature) {
		return errEngineRetirementCounts
	}
	return nil
}

func retirementEngineSourceHead(meta retirementEngineCheckpoint, rows []retirementEngineCount, unresolved retirementEngineCount) string {
	// This is a digest of the approved count projection and exact durable
	// flush identity, not a row-level database/history hash or a stop proof.
	payload, _ := json.Marshal(struct {
		Checkpoint   retirementEngineCheckpoint
		Rows         []retirementEngineCount
		Unattributed retirementEngineCount
	}{meta, rows, unresolved})
	return standardV2PreflightDigest(append([]byte("BITDX_FUTURES_V2_ENGINE_RETIREMENT_COUNT_HEAD_V1\n"), payload...))
}

func validateRetirementEngineProjection(p retirementEngineFence, meta retirementEngineCheckpoint, rows []retirementEngineCount) ([]retirementEngineCount, retirementEngineCount, error) {
	var z retirementEngineCount
	if meta.Generation != p.LegacyGeneration || meta.TrackingSinceNS != p.ExpectedTrackingSinceNS || meta.LastFlushNS != p.ExpectedLastFlushNS ||
		len(rows) != len(p.Symbols)+1 {
		return nil, z, errEngineRetirementCounts
	}
	var named []retirementEngineCount
	for i, v := range rows {
		wanted := ""
		if i < len(p.Symbols) {
			wanted = p.Symbols[i]
		}
		if v.Symbol != wanted || v.WorkingOrders < 0 || v.ConditionalOrders < 0 || v.OpenPositions < 0 ||
			v.LiquidationPending < 0 || v.MissingSettledFills < 0 || v.UnresolvedClientSubmissions < 0 || v.UnresolvedEngineJournal < 0 ||
			v.LiquidationPending > v.OpenPositions {
			return nil, z, errEngineRetirementCounts
		}
		if i == len(p.Symbols) {
			z = v
		} else {
			named = append(named, v)
		}
	}
	if retirementEngineSourceHead(meta, named, z) != p.ExpectedSourceHead {
		return nil, retirementEngineCount{}, errEngineRetirementCounts
	}
	return named, z, nil
}

// The six source tables are existing engine-owned canonical records. Refuse
// an RLS/policy projection, views, missing coverage, owners or write grants.
// Other sources such as pending backend sync, delivery, bots and wallets are
// not queried or inferred by this role.
const retirementEngineRoleCheck = `
SELECT current_setting('transaction_isolation')='repeatable read'
   AND current_setting('transaction_read_only')='on'
   AND current_database()=$1 AND current_user=$2 AND session_user=current_user
   AND EXISTS(SELECT FROM pg_catalog.pg_roles x WHERE x.rolname=current_user
              AND NOT x.rolsuper AND NOT x.rolbypassrls AND NOT x.rolreplication
              AND NOT x.rolcreatedb AND NOT x.rolcreaterole)
   AND (SELECT count(*)=6
          FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='public'
           AND c.relname IN ('engine_state_meta','engine_state_orders','engine_state_positions',
                             'engine_state_fills','client_order_reservations','settlement_journal')
           AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
           AND NOT pg_catalog.pg_has_role(current_user,c.relowner,'MEMBER')
           AND pg_catalog.has_table_privilege(c.oid,'SELECT')
           AND NOT pg_catalog.has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES'))
   AND (SELECT count(*)=1 FROM public.engine_state_meta)
`

func engineRetirementOneRead(ctx context.Context, pool *pgxpool.Pool, p retirementEngineFence) (retirementEngineCheckpoint, []retirementEngineCount, error) {
	var meta retirementEngineCheckpoint
	tx, e := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return meta, nil, errEngineRetirementCounts
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = tx.Rollback(closeCtx)
	}()
	var allowed bool
	if e = tx.QueryRow(ctx, retirementEngineRoleCheck, p.Database, p.Reader).Scan(&allowed); e != nil || !allowed {
		return meta, nil, errEngineRetirementCounts
	}
	var tracking, flushed time.Time
	e = tx.QueryRow(ctx, "SELECT generation,tracking_since,last_flush_at FROM public.engine_state_meta WHERE id=1").Scan(&meta.Generation, &tracking, &flushed)
	if e != nil {
		return meta, nil, errEngineRetirementCounts
	}
	meta.TrackingSinceNS, meta.LastFlushNS = tracking.UnixNano(), flushed.UnixNano()
	if meta.Generation != p.LegacyGeneration || meta.LastFlushNS != p.ExpectedLastFlushNS || meta.TrackingSinceNS != p.ExpectedTrackingSinceNS {
		return meta, nil, errEngineRetirementCounts
	}
	it, e := tx.Query(ctx, retirementEngineCountsSQL, p.Symbols)
	if e != nil {
		return meta, nil, errEngineRetirementCounts
	}
	var rows []retirementEngineCount
	for it.Next() {
		var r retirementEngineCount
		if it.Scan(&r.Symbol, &r.WorkingOrders, &r.ConditionalOrders, &r.OpenPositions, &r.LiquidationPending,
			&r.MissingSettledFills, &r.UnresolvedClientSubmissions, &r.UnresolvedEngineJournal) != nil ||
			len(rows) >= len(p.Symbols)+1 {
			it.Close()
			return meta, nil, errEngineRetirementCounts
		}
		rows = append(rows, r)
	}
	it.Close()
	if it.Err() != nil || tx.Rollback(ctx) != nil {
		return meta, nil, errEngineRetirementCounts
	}
	return meta, rows, nil
}

// Unmounted read-only collector. No command/environment discovery, connection
// creation, data writes, signing keys or activation. Calling hosts must
// independently provide their already-approved exact dedicated read pool.
func collectRetirementEngineCounts(ctx context.Context, pool *pgxpool.Pool, pins []byte, approvedPinsDigest string,
	sealed retirementEngineSignedFence, now time.Time) (retirementEngineCountExport, error) {
	var out retirementEngineCountExport
	if ctx == nil || ctx.Err() != nil || pool == nil || verifyRetirementEngineFence(pins, approvedPinsDigest, sealed, now) != nil {
		return out, errEngineRetirementCounts
	}
	p := sealed.Fence
	cfg := pool.Config().ConnConfig
	tls := cfg.TLSConfig
	if cfg.User != p.Reader || cfg.Database != p.Database || tls == nil || tls.InsecureSkipVerify || tls.RootCAs == nil ||
		tls.ServerName != p.TLSName || len(cfg.Fallbacks) != 0 {
		return out, errEngineRetirementCounts
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	a, ar, e := engineRetirementOneRead(bounded, pool, p)
	if e != nil {
		return out, errEngineRetirementCounts
	}
	rows, unknown, e := validateRetirementEngineProjection(p, a, ar)
	if e != nil {
		return out, errEngineRetirementCounts
	}
	b, br, e := engineRetirementOneRead(bounded, pool, p)
	if e != nil || a != b || !slices.Equal(ar, br) || bounded.Err() != nil ||
		time.Now().UTC().Unix() >= p.Expires {
		return out, errEngineRetirementCounts
	}
	return retirementEngineCountExport{
		Version: 1, Source: "engine", Release: p.Release, Fence: p.Fence, ReleaseEpoch: p.ReleaseEpoch, Checkpoint: b,
		ObservedUnix: now.Unix(), ExpectedAndVerifiedHead: p.ExpectedSourceHead, Rows: rows, Unattributed: unknown,
		Unsigned: true, EngineSourceOnly: true,
		UnverifiedSources: retirementEngineUnverifiedSources(),
	}, nil
}

func retirementEngineUnverifiedSources() []string {
	return []string{"wallet and all collateral/fee/liability registers", "queued/deferred protection and funding",
		"durable pending wallet sync, broker/consumer, and bot retries", "persistent writer exclusion across nodes, process restart, or binary rollback"}
}
