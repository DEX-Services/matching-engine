package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	RecoveryPath        = "/internal/v2/futures/recovery/snapshot"
	maxRecoverySnapshot = 1 << 20
	maxRecoveryReply    = 1_450_000 // one base64 snapshot plus a manifest and signature
)

var recoveryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$`)
var recoveryClientID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// RecoveryExpectation is supplied by the independently approved release
// and durable checkpoint evidence, never by the endpoint's response.
// A monotonically newer but unapproved checkpoint is not an exact recovery.
type RecoveryExpectation struct {
	ReleaseRef, CheckpointRef, ApprovalRef, SnapshotSHA256 string
	ReleaseEpoch, Sequence                                 int64
	Signer                                                 ed25519.PublicKey
}

type recoveryRequest struct {
	Symbol          string `json:"symbol"`
	CheckpointRef   string `json:"checkpointRef"`
	MinimumSequence int64  `json:"minimumSequence"`
}
type recoveryEnvelope struct {
	Sequence  int64  `json:"sequence"`
	Snapshot  []byte `json:"snapshot"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

// recoveryManifest field order is the independently signed byte protocol.
type recoveryManifest struct {
	Version               int       `json:"version"`
	Symbol                string    `json:"symbol"`
	ReleaseRef            string    `json:"releaseRef"`
	ReleaseEpoch          int64     `json:"releaseEpoch"`
	Writer                string    `json:"writer"`
	Generation            int64     `json:"generation"`
	CheckpointRef         string    `json:"checkpointRef"`
	Sequence              int64     `json:"sequence"`
	ApprovalRef           string    `json:"approvalRef"`
	Product               string    `json:"product"`
	Currency              string    `json:"currency"`
	IssuedAt              time.Time `json:"issuedAt"`
	ExpiresAt             time.Time `json:"expiresAt"`
	SnapshotSHA256        string    `json:"snapshotSHA256"`
	V1Drained             bool      `json:"v1Drained"`
	V1Orders              int64     `json:"v1Orders"`
	V1Positions           int64     `json:"v1Positions"`
	V1OrderLocks          int64     `json:"v1OrderLocks"`
	V1CashLocks           int64     `json:"v1CashLocks"`
	V1UnreconciledEffects int64     `json:"v1UnreconciledEffects"`
}

type RecoveryOrder struct {
	ID, Account, ClientID, Side                              string
	PriceRaw, QtyRaw, FilledRaw, HeldRaw, CreatedNS, Version int64
	Leverage                                                 int64
}
type RecoveryPosition struct {
	ID, Account, Side                               string
	QtyRaw, EntryPriceRaw, RiskRaw, FeeRaw, Version int64
}
type RecoveryEffect struct{ ID, Kind, Digest string }
type RecoveryEvent struct{ EffectID, TradeID, CandidateDigest string }
type recoveryView struct {
	Symbol, ReleaseRef string
	ReleaseEpoch       int64
	Orders             []RecoveryOrder
	Positions          []RecoveryPosition
	Effects            []RecoveryEffect
	Outbox             []RecoveryEvent
	CustodyReconciled  bool
	UnresolvedEffects  int64
}

// RecoverySnapshot is verified read-only evidence. It cannot authorize a
// reserve, cancel, publication, settlement or market activation.
type RecoverySnapshot struct {
	Symbol, ReleaseRef, CheckpointRef, ApprovalRef, SnapshotSHA256, Writer string
	ReleaseEpoch, Sequence, WriterGeneration                               int64
	Orders                                                                 []RecoveryOrder
	Positions                                                              []RecoveryPosition
	Effects                                                                []RecoveryEffect
	Outbox                                                                 []RecoveryEvent
	// Only successful signature+pin verification can supply publication provenance.
	publication *recoveryPublicationSeal
}

func validRecoveryDigest(s string) bool {
	if len(s) != 64 || s == "0000000000000000000000000000000000000000000000000000000000000000" {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}
func validRecoveryExpectation(p RecoveryExpectation) bool {
	return recoveryID.MatchString(p.ReleaseRef) && recoveryID.MatchString(p.CheckpointRef) && recoveryID.MatchString(p.ApprovalRef) &&
		p.ReleaseEpoch > 0 && p.Sequence > 0 && validRecoveryDigest(p.SnapshotSHA256) && len(p.Signer) == ed25519.PublicKeySize &&
		!bytes.Equal(p.Signer, make([]byte, ed25519.PublicKeySize))
}

// ReadRecovery uses the same pinned mTLS peer and exact lease as settlement,
// but a distinct read endpoint. It never follows redirects, returns no partial
// inventory and may not supply a writer/provider on its own.
func (c *Client) ReadRecovery(ctx context.Context, l Lease, p RecoveryExpectation) (out RecoverySnapshot, e error) {
	if c == nil || ctx == nil || !c.MatchesBinding(l.symbol, l.owner) || !l.Matches(c.symbol, c.writer, l.epoch) || !validRecoveryExpectation(p) {
		return out, ErrAuthority
	}
	p.Signer = append(ed25519.PublicKey(nil), p.Signer...)
	base, ok := strings.CutSuffix(c.url, SettlementPath)
	if !ok {
		return out, ErrAuthority
	}
	wire, e := readRecoveryEnvelope(ctx, c.http, base+RecoveryPath, l, p)
	if e != nil {
		return out, e
	}
	return verifyRecoverySnapshot(wire, l, p, time.Now().UTC())
}

func readRecoveryEnvelope(ctx context.Context, client *http.Client, path string, l Lease, p RecoveryExpectation) (out recoveryEnvelope, e error) {
	body, e := json.Marshal(recoveryRequest{Symbol: l.symbol, CheckpointRef: p.CheckpointRef, MinimumSequence: p.Sequence})
	if e != nil {
		return out, ErrInvalid
	}
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
	if e != nil {
		return out, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.epoch, 10))
	req.Header.Set(WriterTokenHeader, l.token)
	res, e := client.Do(req)
	if e != nil {
		return out, ErrUnknown
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return out, ErrAuthority
	}
	mt, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || mt != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return out, ErrAuthority
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxRecoveryReply+1))
	var wire recoveryEnvelope
	if e != nil || len(raw) > maxRecoveryReply || !strictRecoveryJSON(raw, &wire) {
		return out, ErrAuthority
	}
	return wire, nil
}

// VerifyRecoveryBundle revalidates the exact independently signed and pinned
// wallet checkpoint provided to an offline candidate. The result is read-only;
// it neither establishes a current network lease nor grants mutation/activation.
func VerifyRecoveryBundle(l Lease, p RecoveryExpectation, sequence int64, snapshot, manifest, signature []byte) (RecoverySnapshot, error) {
	if !l.Matches(l.symbol, l.owner, l.epoch) {
		return RecoverySnapshot{}, ErrAuthority
	}
	return verifyRecoverySnapshot(recoveryEnvelope{Sequence: sequence, Snapshot: snapshot, Manifest: manifest, Signature: signature},
		l, p, time.Now().UTC())
}

func verifyRecoverySnapshot(w recoveryEnvelope, l Lease, p RecoveryExpectation, now time.Time) (out RecoverySnapshot, e error) {
	if !validRecoveryExpectation(p) || w.Sequence != p.Sequence || len(w.Manifest) == 0 || len(w.Manifest) > 8192 ||
		len(w.Snapshot) == 0 || len(w.Snapshot) > maxRecoverySnapshot || len(w.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(p.Signer, w.Manifest, w.Signature) {
		return out, ErrAuthority
	}
	var m recoveryManifest
	if !strictRecoveryJSON(w.Manifest, &m) {
		return out, ErrAuthority
	}
	canonical, e := json.Marshal(m)
	sum := sha256.Sum256(w.Snapshot)
	if e != nil || !bytes.Equal(canonical, w.Manifest) || m.Version != 1 || m.Symbol != l.symbol || m.ReleaseRef != p.ReleaseRef ||
		m.ReleaseEpoch != p.ReleaseEpoch || m.Writer != l.owner || m.Generation != l.epoch || m.CheckpointRef != p.CheckpointRef ||
		m.Sequence != p.Sequence || m.ApprovalRef != p.ApprovalRef || m.Product != "LIMIT_GTC" || m.Currency != "BI2XUSD" ||
		m.IssuedAt.IsZero() || m.IssuedAt.After(now) || !m.ExpiresAt.After(now) || m.ExpiresAt.Sub(m.IssuedAt) > 15*time.Minute ||
		!m.V1Drained || m.V1Orders != 0 || m.V1Positions != 0 || m.V1OrderLocks != 0 || m.V1CashLocks != 0 || m.V1UnreconciledEffects != 0 ||
		m.SnapshotSHA256 != p.SnapshotSHA256 || m.SnapshotSHA256 != hex.EncodeToString(sum[:]) {
		return out, ErrAuthority
	}
	var s recoveryView
	if !strictRecoveryJSON(w.Snapshot, &s) || s.Symbol != m.Symbol || s.ReleaseRef != m.ReleaseRef || s.ReleaseEpoch != m.ReleaseEpoch ||
		!s.CustodyReconciled || s.UnresolvedEffects != 0 || !validRecoveryRows(s) {
		return out, ErrAuthority
	}
	publication := sealRecoveryPublication(m, s)
	return RecoverySnapshot{Symbol: m.Symbol, ReleaseRef: m.ReleaseRef, ReleaseEpoch: m.ReleaseEpoch, CheckpointRef: m.CheckpointRef,
		ApprovalRef: m.ApprovalRef, SnapshotSHA256: m.SnapshotSHA256, Sequence: m.Sequence, Writer: m.Writer, WriterGeneration: m.Generation,
		Orders: s.Orders, Positions: s.Positions, Effects: s.Effects, Outbox: s.Outbox, publication: publication}, nil
}

func validRecoveryRows(s recoveryView) bool {
	if s.Orders == nil || s.Positions == nil || s.Effects == nil || s.Outbox == nil ||
		len(s.Orders) > 512 || len(s.Positions) > 1024 || len(s.Effects) > 2048 || len(s.Outbox) > 2048 {
		return false
	}
	ids := make(map[string]bool, len(s.Orders)+len(s.Positions))
	var last, bid, ask int64
	var priorID string
	for _, o := range s.Orders {
		r, _ := json.Marshal([4]string{s.Symbol, s.ReleaseRef, o.Account, o.ClientID})
		h := sha256.Sum256(r)
		if o.ID != "v2-"+hex.EncodeToString(h[:]) || ids[o.ID] || !recoveryID.MatchString(o.Account) || !recoveryClientID.MatchString(o.ClientID) ||
			o.QtyRaw <= 0 || o.FilledRaw < 0 || o.FilledRaw >= o.QtyRaw || o.PriceRaw <= 0 || o.HeldRaw <= 0 || o.Version < 1 ||
			o.Leverage < 1 || o.Leverage > 100 || o.CreatedNS <= 0 || o.CreatedNS < last || (o.CreatedNS == last && o.ID <= priorID) {
			return false
		}
		switch o.Side {
		case "LONG":
			bid = max(bid, o.PriceRaw)
		case "SHORT":
			if ask == 0 || o.PriceRaw < ask {
				ask = o.PriceRaw
			}
		default:
			return false
		}
		ids[o.ID] = true
		last, priorID = o.CreatedNS, o.ID
	}
	if ask > 0 && bid >= ask {
		return false
	}
	for _, p := range s.Positions {
		if ids[p.ID] || !recoveryID.MatchString(p.ID) || !recoveryID.MatchString(p.Account) || (p.Side != "LONG" && p.Side != "SHORT") ||
			p.QtyRaw <= 0 || p.EntryPriceRaw <= 0 || p.RiskRaw <= 0 || p.FeeRaw < 0 || p.Version < 1 {
			return false
		}
		ids[p.ID] = true
	}
	seen := make(map[string]string, len(s.Effects))
	pending := 0
	for _, e := range s.Effects {
		if !recoveryID.MatchString(e.ID) || !validRecoveryDigest(e.Digest) || seen[e.ID] != "" {
			return false
		}
		switch e.Kind {
		case "reserve", "cancel":
		case "opening", "closing":
			pending++
		default:
			return false
		}
		seen[e.ID] = e.Kind
	}
	if len(s.Outbox) != pending {
		return false
	}
	t := make(map[string]bool, len(s.Outbox))
	for _, e := range s.Outbox {
		kind := seen[e.EffectID]
		if (kind != "opening" && kind != "closing") || !recoveryID.MatchString(e.TradeID) || t[e.TradeID] || !validRecoveryDigest(e.CandidateDigest) {
			return false
		}
		delete(seen, e.EffectID)
		t[e.TradeID] = true
	}
	return true
}

// The wire snapshot uses PostgreSQL JSONB's member order, so checking a
// re-marshal byte equality would not work here. Refuse ambiguous duplicate
// keys before regular typed parsing, while preserving exactly signed bytes.
func strictRecoveryJSON(raw []byte, out any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 16 {
			return false
		}
		v, e := d.Token()
		if e != nil || v == nil {
			return false
		}
		kind, ok := v.(json.Delim)
		if !ok {
			return true
		}
		switch kind {
		case '{':
			fields := map[string]bool{}
			for d.More() {
				n, e := d.Token()
				name, ok := n.(string)
				if e != nil || !ok || fields[strings.ToLower(name)] {
					return false
				}
				fields[strings.ToLower(name)] = true
				if !walk(depth + 1) {
					return false
				}
			}
			v, e = d.Token()
			return e == nil && v == json.Delim('}')
		case '[':
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			v, e = d.Token()
			return e == nil && v == json.Delim(']')
		default:
			return false
		}
	}
	if !walk(0) {
		return false
	}
	if _, e := d.Token(); e != io.EOF {
		return false
	}
	p := json.NewDecoder(bytes.NewReader(raw))
	p.DisallowUnknownFields()
	return p.Decode(out) == nil && p.Decode(new(any)) == io.EOF
}
