package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"strings"
)

const (
	OwnerModeRecoveryDomainV3    = "BITDX_FUTURES_V3_RECOVERY_V1\n"
	ownerModeMaxRecoveryReadV3   = 3 << 20
	ownerModeMaxRecoveryBookV3   = 512 << 10
	ownerModeMaxRecoverySourceV3 = 1 << 20
)

// Ordered canonical signed manifest of the original exact native read, its
// immutable decision witness and independently approved current checkpoint.
// The read itself is unsigned; it supplies neither the signer nor the
// approved current checkpoint reference. No signer is generated here.
type OwnerModeRecoveryManifestV3 struct {
	Version               int    `json:"version"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	OrderID               string `json:"orderId"`
	PlanSHA256            string `json:"planSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	ReaderSHA256          string `json:"readerSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}

// This must come from an independently admitted protected operator and
// current-head authority, not from the response, its manifest, the plan,
// or an ambient configuration. Distinct keys do not establish actual
// organizational independence. Protected provisioning must establish that
// recovery custody is separate from actual owner, maker, policy and checkpoint
// roles. This verifier verifies bytes, not deployed key custody.
type OwnerModeRecoveryPinV3 struct {
	ReleaseRef, Symbol, WriterID, CurrentCheckpointRef                         string
	ReleaseEpoch, WriterGeneration, CurrentSourceSequence, CurrentBookSequence int64
	CurrentSourceSHA256, CurrentBookSHA256, LeaseSHA256                        string
	RecoverySignerRef, CheckpointSignerRef, CheckpointSignerSHA256             string
	RecoverySigner                                                             ed25519.PublicKey
	ExpiresUnix                                                                int64
}

// Exact ordinary resting native producer row. HeldRaw is the actual numeric
// sum of two bigint values and need not fit an int64; no narrowing or money
// calculation from the mirror is authorized.
type OwnerModeRecoveryBookRowV3 struct {
	ID             string      `json:"id"`
	Account        string      `json:"account"`
	ClientID       string      `json:"clientId"`
	Side           string      `json:"side"`
	PriceRaw       int64       `json:"priceRaw"`
	MaxPriceRaw    int64       `json:"maxPriceRaw"`
	QtyRaw         int64       `json:"qtyRaw"`
	FilledRaw      int64       `json:"filledRaw"`
	RemainingRaw   int64       `json:"remainingRaw"`
	Leverage       int64       `json:"leverage"`
	HeldRaw        json.Number `json:"heldRaw"`
	HeldRiskRaw    int64       `json:"heldRiskRaw"`
	HeldFeeRaw     int64       `json:"heldFeeRaw"`
	CreatedNS      int64       `json:"createdNS"`
	Version        int64       `json:"version"`
	PolicyRef      string      `json:"policyRef"`
	PolicySHA256   string      `json:"policySha256"`
	CustodyRef     string      `json:"custodyRef"`
	CustodyVersion int64       `json:"custodyVersion"`
	CustodySHA256  string      `json:"custodySha256"`
}

type ownerModeRecoveryReadV3 struct {
	Version               int    `json:"version"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	PlanSHA256            string `json:"planSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	OutcomeBytes          string `json:"outcomeBytes"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	PostSourceBytes       string `json:"postSourceBytes"`
	PostBookBytes         string `json:"postBookBytes"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
}
type ownerModeRecoveryBookImageV3 struct {
	Version      int               `json:"version"`
	ReleaseRef   string            `json:"releaseRef"`
	ReleaseEpoch int64             `json:"releaseEpoch"`
	Symbol       string            `json:"symbol"`
	BookSequence int64             `json:"bookSequence"`
	Orders       []json.RawMessage `json:"orders"`
}
type ownerModeRecoverySourceImageV3 struct {
	Version          int               `json:"version"`
	ReleaseRef       string            `json:"releaseRef"`
	ReleaseEpoch     int64             `json:"releaseEpoch"`
	Symbol           string            `json:"symbol"`
	WriterID         string            `json:"writerId"`
	WriterGeneration int64             `json:"writerGeneration"`
	SourceSequence   int64             `json:"sourceSequence"`
	BookSequence     int64             `json:"bookSequence"`
	BookSHA256       string            `json:"bookSha256"`
	Custody          []json.RawMessage `json:"custody"`
	Positions        []json.RawMessage `json:"positions"`
	Effects          []json.RawMessage `json:"effects"`
	Outcomes         []json.RawMessage `json:"outcomes"`
	Outbox           []json.RawMessage `json:"outbox"`
}
type ownerModeRecoveryCustodyV3 struct {
	OwnerID       string `json:"ownerId"`
	CustodyRef    string `json:"custodyRef"`
	Version       int64  `json:"version"`
	CustodySHA256 string `json:"custodySha256"`
}
type ownerModeRecoveryLotV3 struct {
	ID               string      `json:"id"`
	Account          string      `json:"account"`
	Side             string      `json:"side"`
	QtyRaw           int64       `json:"qtyRaw"`
	EntryPriceRaw    int64       `json:"entryPriceRaw"`
	EntryNotionalRaw json.Number `json:"entryNotionalRaw"`
	RiskRaw          int64       `json:"riskRaw"`
	FeeRaw           int64       `json:"feeRaw"`
	Version          int64       `json:"version"`
	OriginOrderID    string      `json:"originOrderId"`
}
type ownerModeRecoveryEffectV3 struct {
	EffectID      string `json:"effectId"`
	PlanSHA256    string `json:"planSha256"`
	ReceiptSHA256 string `json:"receiptSha256"`
}
type ownerModeRecoveryOutcomeV3 struct {
	PlanSHA256    string `json:"planSha256"`
	OutcomeSHA256 string `json:"outcomeSha256"`
}
type ownerModeRecoveryEventV3 struct {
	PlanSHA256  string `json:"planSha256"`
	EventSHA256 string `json:"eventSha256"`
}

// Opaque verifier-produced evidence, not a provider or mutation token.
// Only an immediate current image is available for Book reconstruction.
// Internal verification provenance for protected consumers that independently
// pin the role/key and exact current checkpoint/lease. No wire change.
type ownerModeRecoveryProvenanceV3 struct {
	recoveryRef, recoverySHA256, checkpointRef, checkpointSHA256, leaseSHA256 string
}

func ownerModeRecoveryProvenanceFromPinV3(pin OwnerModeRecoveryPinV3) ownerModeRecoveryProvenanceV3 {
	return ownerModeRecoveryProvenanceV3{pin.RecoverySignerRef, ownerModeDigestV3(pin.RecoverySigner), pin.CheckpointSignerRef, pin.CheckpointSignerSHA256, pin.LeaseSHA256}
}

type OwnerModeVerifiedRecoveryV3 struct {
	manifest   OwnerModeRecoveryManifestV3
	provenance ownerModeRecoveryProvenanceV3
	outcome    []byte
	book       []OwnerModeRecoveryBookRowV3
	immediate  bool
}

func (v OwnerModeVerifiedRecoveryV3) OriginalOutcome() ([]byte, bool) {
	if len(v.outcome) == 0 {
		return nil, false
	}
	return bytes.Clone(v.outcome), true
}

// ObservationExpiresUnix applies to both immediate current images and
// historical original replays. A verified historical result is not exempt
// from the current independent recovery signature's freshness boundary.
func (v OwnerModeVerifiedRecoveryV3) ObservationExpiresUnix() (int64, bool) {
	if len(v.outcome) == 0 {
		return 0, false
	}
	return v.manifest.ExpiresUnix, true
}

func (v OwnerModeVerifiedRecoveryV3) CurrentBook() (OwnerModeRecoveryManifestV3, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.immediate || len(v.outcome) == 0 {
		return OwnerModeRecoveryManifestV3{}, nil, false
	}
	return v.manifest, append([]OwnerModeRecoveryBookRowV3{}, v.book...), true
}

// SQL produces exact PostgreSQL jsonb::text bytes, not Go canonical
// field order. Hash the original bytes and require each object to contain
// exactly the declared case-sensitive fields, including zero-valued fields.
// No duplicate/unknown/missing keys, null or trailing value.
func ownerModeReadObjectV3(raw []byte, out any, keys ...string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return false
	}
	known := make(map[string]bool, len(keys))
	for _, k := range keys {
		known[k] = false
	}
	n := 0
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		seen, valid := known[k]
		if e != nil || !ok || !valid || seen {
			return false
		}
		known[k] = true
		n++
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
		// Numeric(38,0) and numeric sums are literal SQL JSON numbers,
		// not JSON strings accepted via json.Number's permissive decoder.
		if (k == "heldRaw" || k == "entryNotionalRaw") && (len(bytes.TrimSpace(v)) == 0 || bytes.TrimSpace(v)[0] < '0' || bytes.TrimSpace(v)[0] > '9') {
			return false
		}
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') || n != len(keys) {
		return false
	}
	if _, e = d.Token(); e != io.EOF {
		return false
	}
	p := json.NewDecoder(bytes.NewReader(raw))
	p.DisallowUnknownFields()
	return p.Decode(out) == nil && p.Decode(new(any)) == io.EOF
}
func ownerModeRecoveryB64V3(s string, max int) ([]byte, bool) {
	if len(s) == 0 || len(s) > base64.StdEncoding.EncodedLen(max) {
		return nil, false
	}
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	return b, e == nil && len(b) > 0 && len(b) <= max && base64.StdEncoding.EncodeToString(b) == s
}
func ownerModeRecoveryIntegerV3(n json.Number) (*big.Int, bool) {
	s := string(n)
	if len(s) == 0 || len(s) > 38 || (len(s) > 1 && s[0] == '0') {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	v, ok := new(big.Int).SetString(s, 10)
	return v, ok
}
func ownerModeRecoveryPinValidV3(p OwnerModeRecoveryPinV3) bool {
	return ownerModeRecoveryPinValidInScopeV3(p, ownerModeStockScopeV3)
}
func ownerModeRecoveryPinValidInScopeV3(p OwnerModeRecoveryPinV3, scope ownerModeScopeV3) bool {
	return ownerModeIDsV3(p.ReleaseRef, p.WriterID, p.CurrentCheckpointRef, p.RecoverySignerRef, p.CheckpointSignerRef) &&
		ownerModeScopeSymbolV3(scope, p.Symbol) && p.ReleaseEpoch > 0 && p.WriterGeneration > 0 && p.CurrentSourceSequence > 0 && p.CurrentBookSequence > 0 &&
		ownerModeDigestsV3(p.CurrentSourceSHA256, p.CurrentBookSHA256, p.LeaseSHA256, p.CheckpointSignerSHA256) &&
		p.RecoverySignerRef != p.CheckpointSignerRef && len(p.RecoverySigner) == ed25519.PublicKeySize &&
		!bytes.Equal(p.RecoverySigner, make([]byte, ed25519.PublicKeySize)) &&
		ownerModeDigestV3(p.RecoverySigner) != p.CheckpointSignerSHA256 && p.ExpiresUnix > 0
}

// Verify a protected, independently signed original OPENING decision and
// snapshot from the exact native read_atomic_v3_outcome_v1 producer. No
// cancellation/close or unsigned recovery, no issuer, no actual role grant.
// All byte inputs must belong to this exact authorized observation; callers
// use their actual trusted clock and separately recheck the current lease and
// head before acting. A later valid original replay is never a current Book.
func VerifyOwnerModeRecoveryV3(pin OwnerModeRecoveryPinV3, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (OwnerModeVerifiedRecoveryV3, error) {
	var zero OwnerModeVerifiedRecoveryV3
	deny := ErrOwnerModeInvalidV3
	if !ownerModeRecoveryPinValidV3(pin) || nowUnix < 1 || nowUnix >= pin.ExpiresUnix ||
		len(planRaw) == 0 || len(planRaw) > ownerModeMaxPlanBytesV3 || len(readerRaw) == 0 || len(readerRaw) > ownerModeMaxRecoveryReadV3 ||
		len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != ed25519.SignatureSize {
		return zero, deny
	}
	// Snapshot only bounded inputs. No caller-owned slice may be concurrently
	// mutated during capture, including the independently approved key.
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	plan, e := DecodeOwnerModePlanV3(planRaw)
	if e != nil || plan.Intent.ReduceOnly || !ownerModeRecoveryPinValidV3(pin) {
		return zero, deny
	}
	var m OwnerModeRecoveryManifestV3
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) ||
		!ed25519.Verify(pin.RecoverySigner, append([]byte(OwnerModeRecoveryDomainV3), manifestRaw...), signature) ||
		m.Version != 3 || m.SignerRef != pin.RecoverySignerRef || m.CurrentCheckpointRef != pin.CurrentCheckpointRef ||
		m.CurrentCheckpointRef == plan.CheckpointRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.WriterID != pin.WriterID ||
		m.WriterGeneration != pin.WriterGeneration || m.OrderID != plan.Intent.OrderID || m.PlanSHA256 != ownerModeDigestV3(planRaw) ||
		m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence ||
		m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 ||
		m.ObservedUnix < 1 || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > pin.ExpiresUnix ||
		m.ObservedUnix >= m.ExpiresUnix || plan.Intent.ReleaseRef != pin.ReleaseRef || plan.Intent.ReleaseEpoch != pin.ReleaseEpoch ||
		plan.Intent.Symbol != pin.Symbol || plan.WriterGeneration > m.WriterGeneration ||
		(plan.WriterGeneration == m.WriterGeneration && plan.WriterID != m.WriterID) {
		return zero, deny
	}
	var r ownerModeRecoveryReadV3
	if !ownerModeReadObjectV3(readerRaw, &r, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "planSha256", "outcomeSha256", "outcomeBytes",
		"preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256",
		"postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") ||
		r.Version != m.Version || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.WriterID != m.WriterID || r.WriterGeneration != m.WriterGeneration ||
		r.PlanSHA256 != m.PlanSHA256 || r.OutcomeSHA256 != m.OutcomeSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence ||
		r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence ||
		r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence ||
		r.CurrentBookSequence != m.CurrentBookSequence || r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 ||
		r.PreSourceSequence != plan.CheckpointSequence || r.PreBookSequence != plan.BookSequence || r.PreSourceSHA256 != plan.SourceHeadSHA256 || r.PreBookSHA256 != plan.BookHeadSHA256 ||
		r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 ||
		(r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) ||
		(r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) ||
		r.PostSourceSHA256 == r.PreSourceSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence ||
		r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence ||
		(r.CurrentSourceSequence == r.PostSourceSequence && r.WriterGeneration == plan.WriterGeneration && r.CurrentSourceSHA256 != r.PostSourceSHA256) ||
		(r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) ||
		!ownerModeDigestsV3(r.OutcomeSHA256, r.PostBookSHA256, r.PostSourceSHA256) {
		return zero, deny
	}
	outRaw, ok := ownerModeRecoveryB64V3(r.OutcomeBytes, ownerModeMaxOutcomeBytesV3)
	if !ok || ownerModeDigestV3(outRaw) != r.OutcomeSHA256 {
		return zero, deny
	}
	out, e := DecodeOwnerModeOutcomeV3(outRaw, plan)
	if e != nil || out.DecisionUnix > m.ObservedUnix || (out.Outcome == "REFUSED" && r.PostBookSequence != r.PreBookSequence) || (out.Outcome == "COMMITTED" && out.AtomicCommitRef != "atomic-"+r.PlanSHA256) {
		return zero, deny
	}
	bookRaw, ok := ownerModeRecoveryB64V3(r.PostBookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(bookRaw) != r.PostBookSHA256 {
		return zero, deny
	}
	sourceRaw, ok := ownerModeRecoveryB64V3(r.PostSourceBytes, ownerModeMaxRecoverySourceV3)
	if !ok || ownerModeDigestV3(sourceRaw) != r.PostSourceSHA256 {
		return zero, deny
	}
	book, ok := ownerModeVerifyRecoveryImagesV3(plan, out, r, bookRaw, sourceRaw)
	if !ok {
		return zero, deny
	}
	immediate := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence && r.CurrentSourceSHA256 == r.PostSourceSHA256 &&
		r.CurrentBookSHA256 == r.PostBookSHA256 && r.WriterID == plan.WriterID && r.WriterGeneration == plan.WriterGeneration && m.CurrentCheckpointRef != plan.CheckpointRef
	if !immediate {
		book = nil
	}
	return OwnerModeVerifiedRecoveryV3{manifest: m, provenance: ownerModeRecoveryProvenanceFromPinV3(pin), outcome: outRaw, book: book, immediate: immediate}, nil
}

type ownerModeRecoveryImagesV3 struct {
	book        []OwnerModeRecoveryBookRowV3
	orders      map[string]OwnerModeRecoveryBookRowV3
	cust        map[string]ownerModeRecoveryCustodyV3
	lots        map[string]ownerModeRecoveryLotV3
	effects     map[string]ownerModeRecoveryEffectV3
	events      map[string]bool
	actualCount int
}

// The dedicated exit migration extends the existing cumulative source image
// with independently enrolled clearing custody and exit receipt memberships,
// without changing field names. Parsing these complete original signed
// bytes is shared; opening and exit decisions have separate semantic checks.
func readOwnerModeRecoveryImagesV3(release, symbol, writer string, epoch, generation int64, r ownerModeRecoveryReadV3, bookRaw, sourceRaw []byte) (*ownerModeRecoveryImagesV3, bool) {
	return readOwnerModeRecoveryImagesInScopeV3(release, symbol, writer, epoch, generation, r, bookRaw, sourceRaw, ownerModeStockScopeV3)
}
func readOwnerModeRecoveryImagesInScopeV3(release, symbol, writer string, epoch, generation int64, r ownerModeRecoveryReadV3, bookRaw, sourceRaw []byte, scope ownerModeScopeV3) (*ownerModeRecoveryImagesV3, bool) {
	return readOwnerModeNativeImagesInScopeV3(release, symbol, writer, epoch, generation, r, bookRaw, sourceRaw, scope, true)
}

func readOwnerModeNativeImagesInScopeV3(release, symbol, writer string, epoch, generation int64, r ownerModeRecoveryReadV3, bookRaw, sourceRaw []byte, scope ownerModeScopeV3, requireOriginal bool) (*ownerModeRecoveryImagesV3, bool) {
	var sb ownerModeRecoveryBookImageV3
	var ss ownerModeRecoverySourceImageV3
	bk := []string{"version", "releaseRef", "releaseEpoch", "symbol", "bookSequence", "orders"}
	sk := []string{"version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox"}
	switch scope {
	case ownerModeStockScopeV3:
		if !ownerModeReadObjectV3(bookRaw, &sb, bk...) || !ownerModeReadObjectV3(sourceRaw, &ss, sk...) {
			return nil, false
		}
	case ownerModeBI2XScopeV1:
		var b struct {
			ownerModeRecoveryBookImageV3
			CustodyLane string `json:"custodyLane"`
		}
		var x struct {
			ownerModeRecoverySourceImageV3
			CustodyLane string `json:"custodyLane"`
		}
		if !ownerModeReadObjectV3(bookRaw, &b, append(bk, "custodyLane")...) || !ownerModeReadObjectV3(sourceRaw, &x, append(sk, "custodyLane")...) || b.CustodyLane != BI2XAtomicCustodyLaneV1 || x.CustodyLane != BI2XAtomicCustodyLaneV1 {
			return nil, false
		}
		sb, ss = b.ownerModeRecoveryBookImageV3, x.ownerModeRecoverySourceImageV3
	default:
		return nil, false
	}
	if !ownerModeScopeSymbolV3(scope, symbol) || sb.Version != ownerModeScopeVersionV3(scope) || sb.ReleaseRef != release || sb.ReleaseEpoch != epoch || sb.Symbol != symbol || sb.BookSequence != r.PostBookSequence || sb.Orders == nil || len(sb.Orders) > 512 ||
		ss.Version != ownerModeScopeVersionV3(scope) || ss.ReleaseRef != release || ss.ReleaseEpoch != epoch || ss.Symbol != symbol || ss.WriterID != writer || ss.WriterGeneration != generation || ss.SourceSequence != r.PostSourceSequence || ss.BookSequence != r.PostBookSequence || ss.BookSHA256 != r.PostBookSHA256 ||
		ss.Custody == nil || len(ss.Custody) > 4096 || ss.Positions == nil || len(ss.Positions) > 1024 || ss.Effects == nil || len(ss.Effects) > 2048 || ss.Outcomes == nil || len(ss.Outcomes) > 2048 || ss.Outbox == nil || len(ss.Outbox) > 2048 {
		return nil, false
	}

	cust := map[string]ownerModeRecoveryCustodyV3{}
	refs := map[string]bool{}
	for _, raw := range ss.Custody {
		var c ownerModeRecoveryCustodyV3
		if !ownerModeReadObjectV3(raw, &c, "ownerId", "custodyRef", "version", "custodySha256") || !atomicV3ExitID(c.OwnerID) || !atomicV3ExitID(c.CustodyRef) || c.Version < 1 ||
			!ownerModeValidDigestV3(c.CustodySHA256) || cust[c.OwnerID].OwnerID != "" || refs[c.CustodyRef] {
			return nil, false
		}
		cust[c.OwnerID] = c
		refs[c.CustodyRef] = true
	}
	book := make([]OwnerModeRecoveryBookRowV3, 0, len(sb.Orders))
	orders := map[string]OwnerModeRecoveryBookRowV3{}
	var last, bid, ask int64
	var prior string
	for _, raw := range sb.Orders {
		var o OwnerModeRecoveryBookRowV3
		if !ownerModeReadObjectV3(raw, &o, "id", "account", "clientId", "side", "priceRaw", "maxPriceRaw", "qtyRaw", "filledRaw", "remainingRaw", "leverage", "heldRaw", "heldRiskRaw", "heldFeeRaw", "createdNS", "version", "policyRef", "policySha256", "custodyRef", "custodyVersion", "custodySha256") ||
			!ownerModeIDsV3(o.ID, o.Account, o.PolicyRef, o.CustodyRef) || !ownerModeClientV3.MatchString(o.ClientID) || o.ID != OwnerModeOrderIDV3(symbol, release, o.Account, o.ClientID) ||
			orders[o.ID].ID != "" || !ownerModeSideV3(o.Side) || o.PriceRaw <= 0 || o.MaxPriceRaw < o.PriceRaw || (o.Side == "LONG" && o.MaxPriceRaw != o.PriceRaw) ||
			o.QtyRaw < 1 || o.FilledRaw < 0 || o.FilledRaw >= o.QtyRaw || o.RemainingRaw != o.QtyRaw-o.FilledRaw || o.Leverage < 1 || o.Leverage > 100 || (scope == ownerModeBI2XScopeV1 && o.Leverage > 50) ||
			o.HeldRiskRaw <= 0 || o.HeldFeeRaw < 0 || o.CreatedNS <= 0 || o.CreatedNS < last || (o.CreatedNS == last && o.ID <= prior) || o.Version < 1 ||
			!ownerModeDigestsV3(o.PolicySHA256, o.CustodySHA256) {
			return nil, false
		}
		h, ok := ownerModeRecoveryIntegerV3(o.HeldRaw)
		if !ok || h.Cmp(new(big.Int).Add(big.NewInt(o.HeldRiskRaw), big.NewInt(o.HeldFeeRaw))) != 0 {
			return nil, false
		}
		c, ok := cust[o.Account]
		if !ok || c.CustodyRef != o.CustodyRef || c.Version != o.CustodyVersion || c.CustodySHA256 != o.CustodySHA256 {
			return nil, false
		}
		if o.Side == "LONG" {
			bid = max(bid, o.PriceRaw)
		} else if ask == 0 || o.PriceRaw < ask {
			ask = o.PriceRaw
		}
		last, prior = o.CreatedNS, o.ID
		orders[o.ID] = o
		book = append(book, o)
	}
	if ask > 0 && bid >= ask {
		return nil, false
	}
	lots := map[string]ownerModeRecoveryLotV3{}
	for _, raw := range ss.Positions {
		var l ownerModeRecoveryLotV3
		if !ownerModeReadObjectV3(raw, &l, "id", "account", "side", "qtyRaw", "entryPriceRaw", "entryNotionalRaw", "riskRaw", "feeRaw", "version", "originOrderId") ||
			!ownerModeIDsV3(l.Account, l.OriginOrderID) || lots[l.ID].ID != "" || cust[l.Account].OwnerID == "" || !ownerModeSideV3(l.Side) ||
			!strings.HasSuffix(l.ID, ":"+l.Side) || !ownerModeIDsV3(strings.TrimSuffix(l.ID, ":"+l.Side)) ||
			l.QtyRaw <= 0 || l.EntryPriceRaw <= 0 || l.RiskRaw <= 0 || l.FeeRaw < 0 || l.Version <= 0 {
			return nil, false
		}
		n, ok := ownerModeRecoveryIntegerV3(l.EntryNotionalRaw)
		if !ok || n.Sign() <= 0 {
			return nil, false
		}
		lots[l.ID] = l
	}
	outcomes := map[string]string{}
	for _, raw := range ss.Outcomes {
		var o ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &o, "planSha256", "outcomeSha256") || !ownerModeDigestsV3(o.PlanSHA256, o.OutcomeSHA256) || outcomes[o.PlanSHA256] != "" {
			return nil, false
		}
		outcomes[o.PlanSHA256] = o.OutcomeSHA256
	}
	if requireOriginal && (!ownerModeDigestsV3(r.PlanSHA256, r.OutcomeSHA256) || outcomes[r.PlanSHA256] != r.OutcomeSHA256) {
		return nil, false
	}
	effects := map[string]ownerModeRecoveryEffectV3{}
	actualCount := 0
	for _, raw := range ss.Effects {
		var e ownerModeRecoveryEffectV3
		if !ownerModeReadObjectV3(raw, &e, "effectId", "planSha256", "receiptSha256") || !atomicV3ExitID(e.EffectID) || !ownerModeDigestsV3(e.PlanSHA256, e.ReceiptSHA256) ||
			effects[e.EffectID].EffectID != "" || outcomes[e.PlanSHA256] == "" {
			return nil, false
		}
		effects[e.EffectID] = e
		if e.PlanSHA256 == r.PlanSHA256 {
			actualCount++
		}
	}
	events := map[string]bool{}
	for _, raw := range ss.Outbox {
		var e ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(raw, &e, "planSha256", "eventSha256") || !ownerModeDigestsV3(e.PlanSHA256, e.EventSHA256) ||
			outcomes[e.PlanSHA256] == "" || events[e.PlanSHA256] {
			return nil, false
		}
		events[e.PlanSHA256] = true
	}
	return &ownerModeRecoveryImagesV3{book, orders, cust, lots, effects, events, actualCount}, true
}

func ownerModeVerifyRecoveryImagesV3(plan OwnerModePlanV3, out OwnerModeOutcomeV3, r ownerModeRecoveryReadV3, bookRaw, sourceRaw []byte) ([]OwnerModeRecoveryBookRowV3, bool) {
	return ownerModeVerifyRecoveryImagesInScopeV3(plan, out, r, bookRaw, sourceRaw, ownerModeStockScopeV3)
}
func ownerModeVerifyRecoveryImagesInScopeV3(plan OwnerModePlanV3, out OwnerModeOutcomeV3, r ownerModeRecoveryReadV3, bookRaw, sourceRaw []byte, scope ownerModeScopeV3) ([]OwnerModeRecoveryBookRowV3, bool) {
	i := plan.Intent
	v, ok := readOwnerModeRecoveryImagesInScopeV3(i.ReleaseRef, i.Symbol, plan.WriterID, i.ReleaseEpoch, plan.WriterGeneration, r, bookRaw, sourceRaw, scope)
	if !ok {
		return nil, false
	}
	cust, orders, lots, effects, events, actualCount := v.cust, v.orders, v.lots, v.effects, v.events, v.actualCount
	c, ok := cust[i.OwnerID]
	if !ok || c.CustodyRef != i.CustodyRef || (out.Outcome == "COMMITTED" && c.Version <= i.CustodyVersion) ||
		(out.Outcome == "REFUSED" && (c.Version != i.CustodyVersion || c.CustodySHA256 != i.CustodySHA256)) {
		return nil, false
	}
	taker, exists := orders[i.OrderID]
	if out.Outcome == "COMMITTED" && ownerModeRestingInScopeV3(scope, i) {
		if !exists || taker.Account != i.OwnerID || taker.ClientID != i.ClientID || taker.Side != i.Side || taker.PriceRaw != i.LimitPriceRaw || taker.MaxPriceRaw != i.MaxPriceRaw ||
			taker.QtyRaw != i.QtyRaw || taker.FilledRaw != 0 || taker.RemainingRaw != i.QtyRaw || taker.Leverage != i.Leverage || taker.Version != 1 ||
			taker.PolicyRef != i.PolicyRef || taker.PolicySHA256 != i.PolicySHA256 || taker.CustodyRef != i.CustodyRef {
			return nil, false
		}
	} else if exists {
		return nil, false
	}
	for _, f := range plan.Fills {
		c, ok := cust[f.MakerOwnerID]
		if !ok || c.Version <= f.MakerCustodyVersion {
			return nil, false
		}
		maker, exists := orders[f.MakerOrderID]
		left := f.MakerAvailableQtyRaw - f.QtyRaw
		if left > 0 {
			if !exists || f.MakerOrderVersion == math.MaxInt64 || maker.Version != f.MakerOrderVersion+1 || maker.Account != f.MakerOwnerID ||
				maker.Side != f.MakerSide || maker.PriceRaw != f.PriceRaw || maker.RemainingRaw != left || maker.PolicySHA256 != f.MakerPolicySHA256 {
				return nil, false
			}
		} else if exists {
			return nil, false
		}
		// The actual producer uses trade||':'||native side for each new
		// opening lot. Check the actual observed rows; never create lots
		// or infer a missing entry/amount from the plan.
		for _, want := range []struct{ side, owner, order string }{{i.Side, i.OwnerID, i.OrderID}, {f.MakerSide, f.MakerOwnerID, f.MakerOrderID}} {
			l, ok := lots[f.TradeID+":"+want.side]
			if !ok || l.Account != want.owner || l.Side != want.side || l.OriginOrderID != want.order || l.QtyRaw != f.QtyRaw || l.EntryPriceRaw != f.PriceRaw || l.Version != 1 {
				return nil, false
			}
		}
	}
	expectedCount := 0
	matchReceipt := func(rec *OwnerModeReceiptV3, version int64) bool {
		if rec == nil {
			return true
		}
		expectedCount++
		e, ok := effects[rec.Effect.EffectID]
		stored, err := decodeOwnerModeStoredReceiptInScopeV3(rec.ReceiptBytes, scope)
		// This dedicated opening ledger records the actual taker order
		// revision: 1 at reserve, then one per fill/terminal cancellation.
		// Existence and original bytes are mandatory; no reconstruction.
		return ok && e.PlanSHA256 == r.PlanSHA256 && e.ReceiptSHA256 == rec.ReceiptSHA256 && err == nil && stored.ReceiptVersion == version &&
			stored.RevenueRaw == 0 && stored.RecoveredProfitRaw == 0 && stored.TreasuryRaw == 0
	}
	if !matchReceipt(out.Reserve, 1) || !matchReceipt(out.Remainder, int64(len(out.Fills))+2) {
		return nil, false
	}
	for j := range out.Fills {
		if !matchReceipt(&out.Fills[j], int64(j)+2) {
			return nil, false
		}
	}
	if actualCount != expectedCount {
		return nil, false
	}
	if events[r.PlanSHA256] != (out.Outcome == "COMMITTED") {
		return nil, false
	}
	return v.book, true
}
