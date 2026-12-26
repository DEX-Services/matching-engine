package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"sync"
	"time"
)

// Exactly one immutable independent current read binding per stock contract.
// Live writer lease is used only by the concrete existing private prestate
// transport. No supplied reader body, new authority, or native executor.
type StockMixedCurrentReadConfigV1 struct {
	Reader                                  NativePrestateClientConfigV1
	Lease                                   Lease
	CheckpointOriginal, CheckpointSignature []byte
}
type StockMixedCurrentPreparationConfigV1 struct {
	Preadmission StockMixedPreadmissionPinsV1
	Reads        []StockMixedCurrentReadConfigV1
}

func (StockMixedCurrentPreparationConfigV1) String() string {
	return "private all-nine stock mixed current preparation configuration"
}
func (c StockMixedCurrentPreparationConfigV1) GoString() string           { return c.String() }
func (StockMixedCurrentPreparationConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type stockMixedCurrentScopeV1 struct {
	reader                *NativeStockPrestateClientV1
	lease                 Lease
	checkpoint, signature []byte
}
type StockMixedCurrentPreparerV1 struct {
	mu      sync.Mutex
	closed  bool
	pins    StockMixedPreadmissionPinsV1
	reads   [9]stockMixedCurrentScopeV1
	expires int64
}

func (*StockMixedCurrentPreparerV1) String() string {
	return "private stock mixed current read-only preparer"
}
func (c *StockMixedCurrentPreparerV1) GoString() string { return c.String() }

// Independent current checkpoint can be checked before any protected read.
// The actual complete native raw is independently verified again per read.
func stockMixedCurrentCheckpointV1(p NativePlanPrestatePinV1, raw, sig []byte, now int64) (NativePlanCheckpointV1, bool) {
	var cp NativePlanCheckpointV1
	if len(p.CheckpointSigner) != ed25519.PublicKeySize || bytes.Equal(p.CheckpointSigner, make([]byte, 32)) || len(raw) == 0 || len(raw) > 8192 || len(sig) != 64 ||
		p.Version != 3 || p.Lane != NativeStockPlanLaneV1 || !ownerModeStockV3(p.Symbol) || !ownerModeIDsV3(p.ReleaseRef, p.WriterID, p.CheckpointRef, p.CheckpointSignerRef) ||
		p.ReleaseEpoch <= 0 || p.WriterGeneration <= 0 || p.SourceSequence <= 0 || p.BookSequence <= 0 || !ownerModeDigestsV3(p.SourceSHA256, p.BookSHA256, p.LeaseSHA256) || now <= 0 || now >= p.ExpiresUnix ||
		!ownerModeDecodeV3(raw, &cp, 8192) || !ed25519.Verify(p.CheckpointSigner, append([]byte(nativeStockCheckpointDomainV1), raw...), sig) ||
		cp.Version != 3 || cp.CustodyLane != "" || cp.Lane != "" || cp.CheckpointRef != p.CheckpointRef || cp.ReleaseRef != p.ReleaseRef || cp.ReleaseEpoch != p.ReleaseEpoch ||
		cp.Symbol != p.Symbol || cp.WriterID != p.WriterID || cp.WriterGeneration != p.WriterGeneration || cp.SourceSequence != p.SourceSequence || cp.BookSequence != p.BookSequence ||
		cp.SourceSHA256 != p.SourceSHA256 || cp.BookSHA256 != p.BookSHA256 || cp.ObservedUnix <= 0 || cp.ObservedUnix > now || cp.ExpiresUnix <= now || cp.ExpiresUnix > p.ExpiresUnix || cp.ExpiresUnix > 999999999999 {
		return NativePlanCheckpointV1{}, false
	}
	return cp, true
}

func ownStockMixedCurrentPinsV1(p StockMixedPreadmissionPinsV1, now int64) (StockMixedPreadmissionPinsV1, bool) {
	var z StockMixedPreadmissionPinsV1
	i := &p.Intake
	if len(i.ScopeCheckpoints) != len(stockMixedSymbolsV1) || now <= 0 || now >= i.ApprovedUntilUnix || i.ApprovedUntilUnix > 999999999999 ||
		!ownerModeIDsV3(p.ApprovalRef, i.ActionRef, i.MakerOwnerID, i.PoolOwnerID, i.PoolCustodyRef, i.FundingRef, i.PoolApprovalRef, i.Destination) ||
		!ownerModeDigestsV3(p.ApprovalSHA256, i.PlanSHA256, i.OriginalGrantSHA256) || i.OriginalGrantEpoch <= 0 ||
		p.Approver.Ref == StockMixedPreadmissionRoleV1 || !ownerModeStockV3(i.Book.Head.Symbol) {
		return z, false
	}
	identities := []stockMixedProofIdentityV1{}
	for _, key := range []*OwnerFeeSignerPinV1{&p.Approver, &i.Book.CloseOwner, &i.Book.ProtectionAbsenceSigner, &i.Maker, &i.OrdinaryPool, &i.Publication, &i.Plan} {
		q := *key
		if len(q.Key) != 32 {
			return z, false
		}
		q.Key = bytes.Clone(q.Key)
		if !feeSignerPinGoodV1(q) || q.Ref == StockMixedPreadmissionRoleV1 {
			return z, false
		}
		id := stockMixedProofIdentityForV1(q)
		for _, other := range identities {
			if stockMixedProofAliasV1(id, other) {
				return z, false
			}
		}
		identities = append(identities, id)
		*key = q
	}
	i.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), i.ScopeCheckpoints...)
	refs, keys, names, writers := map[string]bool{}, map[string]string{}, map[string]string{}, map[string]bool{}
	for _, cp := range i.ScopeCheckpoints {
		if cp.WriterID == StockMixedPreadmissionRoleV1 || cp.CheckpointSignerRef == StockMixedPreadmissionRoleV1 {
			return z, false
		}
		writers[cp.WriterID] = true
	}
	for _, id := range identities {
		if writers[id.ref] {
			return z, false
		}
	}
	foundTarget := false
	for j, cp := range i.ScopeCheckpoints {
		if cp.Symbol != stockMixedSymbolsV1[j] || cp.ReleaseRef != i.Book.Head.ReleaseRef || cp.ReleaseEpoch != i.Book.Head.ReleaseEpoch || len(cp.CheckpointSigner) != 32 || refs[cp.CheckpointRef] || writers[cp.CheckpointSignerRef] {
			return z, false
		}
		cp.CheckpointSigner = bytes.Clone(cp.CheckpointSigner)
		id := stockMixedProofIdentityForV1(OwnerFeeSignerPinV1{cp.CheckpointSignerRef, cp.CheckpointSigner})
		if (keys[id.key] != "" && keys[id.key] != id.ref) || (names[id.ref] != "" && names[id.ref] != id.key) {
			return z, false
		}
		for _, x := range identities {
			if stockMixedProofAliasV1(id, x) {
				return z, false
			}
		}
		refs[cp.CheckpointRef], keys[id.key], names[id.ref] = true, id.ref, id.key
		if cp.Symbol == i.Book.Head.Symbol {
			if conditionalHeadV1(NativePlanVerifiedPrestateV1{pin: cp}) != i.Book.Head {
				return z, false
			}
			foundTarget = true
		}
		i.ScopeCheckpoints[j] = cp
	}
	return p, foundTarget
}

// No protected transport principal may also supply any independently
// verified current source or execution proof. Compare canonical DER-SPKI
// (not the raw Ed25519 hash used in signed role documents).
func stockMixedCurrentProofSPKIsV1(p StockMixedPreadmissionPinsV1) (map[string]bool, bool) {
	i := p.Intake
	keys := []ed25519.PublicKey{p.Approver.Key, i.Book.CloseOwner.Key, i.Book.ProtectionAbsenceSigner.Key, i.Maker.Key, i.OrdinaryPool.Key, i.Publication.Key, i.Plan.Key}
	for _, cp := range i.ScopeCheckpoints {
		keys = append(keys, cp.CheckpointSigner)
	}
	out := map[string]bool{}
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, 32)) {
			return nil, false
		}
		der, e := x509.MarshalPKIXPublicKey(key)
		if e != nil {
			return nil, false
		}
		out[ownerModeDigestV3(der)] = true
	}
	return out, true
}

// The actual installed client certificate and configured server SPKI must
// be disjoint from the whole proof roster, not only this symbol's CP key.
// Own PEM before parsing and use those very bytes in the concrete client.
func stockMixedCurrentOwnReadTLSV1(c NativePrestateClientConfigV1, proofSPKIs map[string]bool) (NativePrestateClientConfigV1, bool) {
	var z NativePrestateClientConfigV1
	t := &c.TLS
	if len(t.WriterCertPEM) == 0 || len(t.WriterCertPEM) > 128<<10 || len(t.WriterKeyPEM) == 0 || len(t.WriterKeyPEM) > 128<<10 || len(t.ServerCAPEM) == 0 || len(t.ServerCAPEM) > 1<<20 ||
		!ownerModeDigestsV3(c.ServerSPKISHA256) || proofSPKIs[c.ServerSPKISHA256] {
		return z, false
	}
	t.WriterCertPEM, t.WriterKeyPEM, t.ServerCAPEM = bytes.Clone(t.WriterCertPEM), bytes.Clone(t.WriterKeyPEM), bytes.Clone(t.ServerCAPEM)
	parsed, e := tls.X509KeyPair(t.WriterCertPEM, t.WriterKeyPEM)
	if e != nil || parsed.Leaf == nil || !exactIdentity(parsed.Leaf, t.WriterURI) {
		return z, false
	}
	der, e := x509.MarshalPKIXPublicKey(parsed.Leaf.PublicKey)
	if e != nil || !bytes.Equal(der, parsed.Leaf.RawSubjectPublicKeyInfo) {
		return z, false
	}
	client := ownerModeDigestV3(der)
	if proofSPKIs[client] || client == c.ServerSPKISHA256 {
		return z, false
	}
	return c, true
}

// Constructor uses the nine actual concrete fixed native reader clients.
// No general interface or caller-provided source response enters this path.
func NewStockMixedCurrentPreparerV1(c StockMixedCurrentPreparationConfigV1) (*StockMixedCurrentPreparerV1, error) {
	now := time.Now().UTC().Unix()
	p, ok := ownStockMixedCurrentPinsV1(c.Preadmission, now)
	if !ok || len(c.Reads) != len(stockMixedSymbolsV1) {
		return nil, ErrAuthority
	}
	proofSPKIs, ok := stockMixedCurrentProofSPKIsV1(p)
	if !ok {
		return nil, ErrAuthority
	}
	prep := &StockMixedCurrentPreparerV1{pins: p, expires: p.Intake.ApprovedUntilUnix}
	success := false
	defer func() {
		if !success {
			prep.Close()
		}
	}()
	for j, x := range c.Reads {
		ownReader, ok := stockMixedCurrentOwnReadTLSV1(x.Reader, proofSPKIs)
		if !ok {
			return nil, ErrAuthority
		}
		x.Reader = ownReader
		cp := p.Intake.ScopeCheckpoints[j]
		if len(x.CheckpointOriginal) == 0 || len(x.CheckpointOriginal) > 8192 || len(x.CheckpointSignature) != 64 ||
			!x.Lease.Matches(cp.Symbol, cp.WriterID, cp.WriterGeneration) || !x.Lease.MatchesCommitment(cp.LeaseSHA256) ||
			x.Reader.ReleaseRef != cp.ReleaseRef || x.Reader.ReleaseEpoch != cp.ReleaseEpoch || x.Reader.TLS.Symbol != cp.Symbol || x.Reader.TLS.Writer != cp.WriterID {
			return nil, ErrAuthority
		}
		raw, sig := bytes.Clone(x.CheckpointOriginal), bytes.Clone(x.CheckpointSignature)
		checked, ok := stockMixedCurrentCheckpointV1(cp, raw, sig, now)
		if !ok {
			return nil, ErrAuthority
		}
		prep.expires = min(prep.expires, checked.ExpiresUnix, cp.ExpiresUnix)
		r, e := NewNativeStockPrestateClientV1(x.Reader)
		if e != nil {
			return nil, e
		}
		prep.reads[j] = stockMixedCurrentScopeV1{r, x.Lease, raw, sig}
	}
	success = true
	return prep, nil
}
func (c *StockMixedCurrentPreparerV1) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, x := range c.reads {
		if x.reader != nil {
			x.reader.Close()
		}
	}
}

// Own caller role originals and verify all separate signatures and exact
// scoped approval/plan before taking a current read. No supplied source
// body or caller-selected checkpoint is accepted in this current path.
func (c *StockMixedCurrentPreparerV1) ownInput(raw StockMixedIntakeRawV1, approval StockMixedSignedRawV1, now int64) (StockMixedIntakeRawV1, StockMixedSignedRawV1, int64, bool) {
	var z StockMixedIntakeRawV1
	var zs StockMixedSignedRawV1
	p := c.pins
	if len(raw.Scopes) != 0 || len(raw.Observation) == 0 || len(raw.Observation) > 16384 || len(raw.Inventory) == 0 || len(raw.Inventory) > 8192 {
		return z, zs, 0, false
	}
	raw.Observation, raw.Inventory = bytes.Clone(raw.Observation), bytes.Clone(raw.Inventory)
	for _, x := range []struct {
		doc    *StockMixedSignedRawV1
		pin    OwnerFeeSignerPinV1
		domain string
		max    int
	}{
		{&raw.Close, p.Intake.Book.CloseOwner, StockMixedCloseInstructionDomainV1, 8192},
		{&raw.Absence, p.Intake.Book.ProtectionAbsenceSigner, StockMixedProtectionAbsenceDomainV1, 8192},
		{&raw.Maker, p.Intake.Maker, StockMixedOpenerConsentDomainV1, 8192},
		{&raw.Pool, p.Intake.OrdinaryPool, StockMixedOrdinaryPoolDomainV1, 8192},
		{&raw.Publication, p.Intake.Publication, StockMixedPublicationDomainV1, 8192},
		{&raw.Plan, p.Intake.Plan, StockMixedExecutionPlanDomainV1, 16384},
		{&approval, p.Approver, StockMixedPreadmissionDomainV1, 8192},
	} {
		own, ok := stockMixedOwnSignedV1(*x.doc, x.max)
		if !ok || !feeVerifyV1(x.pin, x.domain, own.Original, own.Signature) {
			return z, zs, 0, false
		}
		*x.doc = own
	}
	var a StockMixedPreadmissionApprovalV1
	var plan StockMixedExecutionPlanV1
	if ownerModeDigestV3(approval.Original) != p.ApprovalSHA256 || ownerModeDigestV3(raw.Plan.Original) != p.Intake.PlanSHA256 ||
		!ownerModeDecodeV3(approval.Original, &a, 8192) || !ownerModeDecodeV3(raw.Plan.Original, &plan, 16384) ||
		a.Version != 1 || a.Kind != StockMixedPreadmissionKindV1 || a.Role != StockMixedPreadmissionRoleV1 || a.ApprovalRef != p.ApprovalRef || a.SignerRef != p.Approver.Ref ||
		a.ActionRef != p.Intake.ActionRef || a.ActionRef != plan.ActionRef || a.EffectID != plan.EffectID || a.TradeID != plan.TradeID || a.Head != p.Intake.Book.Head || a.Head != plan.Head ||
		a.ObservationSHA256 != ownerModeDigestV3(raw.Observation) || a.ObservationSHA256 != plan.ObservationSHA256 || a.PlanSHA256 != p.Intake.PlanSHA256 ||
		a.ObservedUnix < plan.ObservedUnix || a.ExpiresUnix != p.Intake.ApprovedUntilUnix || !stockMixedWindowV1(a.ObservedUnix, a.ExpiresUnix, now, plan.ExpiresUnix) ||
		len(plan.ScopePreheads) != len(stockMixedSymbolsV1) {
		return z, zs, 0, false
	}
	for j, ph := range plan.ScopePreheads {
		cp, read := p.Intake.ScopeCheckpoints[j], c.reads[j]
		if ph.Symbol != cp.Symbol || ph.ReleaseRef != cp.ReleaseRef || ph.ReleaseEpoch != cp.ReleaseEpoch || ph.WriterID != cp.WriterID || ph.WriterGeneration != cp.WriterGeneration ||
			ph.LeaseSHA256 != cp.LeaseSHA256 || ph.CheckpointRef != cp.CheckpointRef || ph.CheckpointSignerRef != cp.CheckpointSignerRef || ph.CheckpointKeySHA256 != ownerModeDigestV3(cp.CheckpointSigner) ||
			ph.CheckpointManifestSHA256 != ownerModeDigestV3(read.checkpoint) || ph.CheckpointSignatureSHA256 != ownerModeDigestV3(read.signature) || ph.SourceSequence != cp.SourceSequence ||
			ph.BookSequence != cp.BookSequence || ph.SourceSHA256 != cp.SourceSHA256 || ph.BookSHA256 != cp.BookSHA256 {
			return z, zs, 0, false
		}
	}
	return raw, approval, min(c.expires, a.ExpiresUnix, plan.ExpiresUnix), true
}

func (c *StockMixedCurrentPreparerV1) readRound(ctx context.Context) ([]StockMixedScopeRawV1, error) {
	out := make([]StockMixedScopeRawV1, 0, len(c.reads))
	for j, x := range c.reads {
		if ctx.Err() != nil || x.reader == nil {
			return nil, ErrUnknown
		}
		cp := c.pins.Intake.ScopeCheckpoints[j]
		raw, e := x.reader.ReadStockNativePrestate(ctx, x.lease)
		if e != nil || ctx.Err() != nil {
			return nil, ErrUnknown
		}
		if _, e = VerifyNativePlanPrestateV1(cp, raw, x.checkpoint, x.signature, time.Now().UTC().Unix()); e != nil {
			return nil, ErrUnknown
		}
		out = append(out, StockMixedScopeRawV1{bytes.Clone(raw), bytes.Clone(x.checkpoint), bytes.Clone(x.signature)})
	}
	return out, nil
}

// An exact captured current proof package for the separately authorized
// Backend preadmitter. It does not carry a writer lease, TLS material or
// any method which can perform preadmission or execution. The Backend must
// independently authenticate and physically recheck its actual scope.
type StockMixedPreparedCurrentV1 struct {
	verified VerifiedStockMixedPreadmissionV1
	original StockMixedIntakeRawV1
	approval StockMixedSignedRawV1
}

func (StockMixedPreparedCurrentV1) String() string {
	return "private verified stock mixed current proof package"
}
func (v StockMixedPreparedCurrentV1) GoString() string           { return v.String() }
func (StockMixedPreparedCurrentV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func (v StockMixedPreparedCurrentV1) NativeAdmission(now int64) (StockMixedPreadmissionNativeV1, bool) {
	// A caller cannot export an expired current proof by supplying an old
	// time to a typed accessor. The independently configured Backend must
	// still perform its own current verification and native physical lock.
	current := time.Now().UTC().Unix()
	a := v.verified.native.Approval
	if !v.verified.valid || current < a.ObservedUnix || current >= a.ExpiresUnix {
		return StockMixedPreadmissionNativeV1{}, false
	}
	return v.verified.NativeAdmission(now)
}

// Originals is the compatible input to Backend's fixed PreadmitVerified,
// not its proof of a database commit. Only independently verified,
// unexpired exact second-round bytes are returned as owned copies.
func (v StockMixedPreparedCurrentV1) Originals(now int64) (StockMixedIntakeRawV1, StockMixedSignedRawV1, bool) {
	var z StockMixedIntakeRawV1
	var zs StockMixedSignedRawV1
	if _, ok := v.NativeAdmission(now); !ok || len(v.original.Scopes) != len(stockMixedSymbolsV1) {
		return z, zs, false
	}
	r := v.original
	r.Observation, r.Inventory = bytes.Clone(r.Observation), bytes.Clone(r.Inventory)
	for _, x := range []*StockMixedSignedRawV1{&r.Close, &r.Absence, &r.Maker, &r.Pool, &r.Publication, &r.Plan} {
		*x = stockMixedCloneAdmissionSignedV1(*x)
	}
	r.Scopes = append([]StockMixedScopeRawV1(nil), r.Scopes...)
	for j, x := range r.Scopes {
		r.Scopes[j] = StockMixedScopeRawV1{bytes.Clone(x.ReaderOriginal), bytes.Clone(x.CheckpointOriginal), bytes.Clone(x.CheckpointSignature)}
	}
	return r, stockMixedCloneAdmissionSignedV1(v.approval), true
}

// Two exact bounded rounds over all nine current sources. Every round is
// independently authenticated by the already reviewed shared preadmission
// verifier. A changed/partial/canceled scope returns no native invocation.
// Success is a prepared transfer value only, not a stored admission or fill.
func (c *StockMixedCurrentPreparerV1) PrepareCurrent(ctx context.Context, raw StockMixedIntakeRawV1, approval StockMixedSignedRawV1) (StockMixedPreparedCurrentV1, error) {
	var z StockMixedPreparedCurrentV1
	if c == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return z, ErrAuthority
	}
	raw, approval, expires, ok := c.ownInput(raw, approval, time.Now().UTC().Unix())
	if !ok {
		return z, ErrAuthority
	}
	bounded, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bounded, time.Unix(expires, 0))
	defer end()
	first, e := c.readRound(checked)
	if e != nil {
		return z, ErrUnknown
	}
	raw.Scopes = first
	if _, e = VerifyStockMixedPreadmissionV1(c.pins, raw, approval, time.Now().UTC().Unix()); e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	second, e := c.readRound(checked)
	if e != nil || len(first) != len(second) || checked.Err() != nil {
		return z, ErrUnknown
	}
	for j, x := range first {
		if !bytes.Equal(x.ReaderOriginal, second[j].ReaderOriginal) || !bytes.Equal(x.CheckpointOriginal, second[j].CheckpointOriginal) || !bytes.Equal(x.CheckpointSignature, second[j].CheckpointSignature) {
			return z, ErrUnknown
		}
	}
	raw.Scopes = second
	v, e := VerifyStockMixedPreadmissionV1(c.pins, raw, approval, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	return StockMixedPreparedCurrentV1{verified: v, original: raw, approval: approval}, nil
}
