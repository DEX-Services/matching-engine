package futuresv2wallet

import (
	"bytes"
	"context"
	"net/http"
	"time"
)

// Already independently verified operator inputs. These exact pins are
// not derived from responses or selected by an order/API caller. Current
// and retained-original roles have their own authenticated approvals; the
// shared current scope lease only restricts their native read authority.
type CrossV6ProtectedReaderPin struct {
	Scope                                                            CrossScopeV1
	Role, Purpose, Symbol, WriterID, LeaseSHA256                     string
	WriterGeneration, ExpiresMS                                      int64
	Origin, ClientURI, ServerURI, ClientSPKISHA256, ServerSPKISHA256 string
	GrantRef, IndependentlyVerifiedGrantSHA256                       string
	OriginalActionRef, OriginalPlanSHA256                            string
}

type CrossV6ProtectedOriginalProof struct {
	Current, Before, After, Plan, FeeTerms []byte
	CurrentPin, BeforePin, AfterPin        CrossWitnessPinV1
	Transition                             CrossTransitionPinV1

	CurrentRole, OriginalRole CrossV6ProtectedReaderPin
}

// ReviewCrossV6ProtectedOriginal binds the existing distinct dedicated
// CURRENT and ORIGINAL endpoints into one read-only recovery proof. It
// returns exact original bytes, not an admission, a current Book, a
// mutation permit or a publication acknowledgement. No client is created
// or provisioned by this method and nothing calls it in default startup.
func ReviewCrossV6ProtectedOriginal(ctx context.Context, current *CrossV6CurrentReadClient, original *CrossV6OriginalReadClient, lease CrossNativeReadLeaseV6, proof CrossV6ProtectedOriginalProof) ([]byte, error) {
	return reviewCrossV6ProtectedOriginalAt(ctx, current, original, lease, proof, func() int64 { return time.Now().UTC().UnixMilli() })
}

func crossV6ProtectedOriginalSeparate(current *CrossV6CurrentReadClient, original *CrossV6OriginalReadClient) bool {
	if current == nil || original == nil || current.transport == nil || original.transport == nil {
		return false
	}
	a, b := current.transport, original.transport
	if a.http == nil || b.http == nil || a.path != CrossV6CurrentReadPath || b.path != CrossV6OriginalReadPath || a.scope != b.scope || a.symbol != b.symbol || a.writer != b.writer || a.base == b.base {
		return false
	}
	keys := []string{a.clientSPKI, a.serverSPKI, b.clientSPKI, b.serverSPKI}
	uris := []string{a.clientURI, a.serverURI, b.clientURI, b.serverURI}
	for i, key := range keys {
		if !ownerModeDigestsV3(key) || uris[i] == "" {
			return false
		}
		for j, previous := range keys[:i] {
			if key == previous || uris[i] == uris[j] {
				return false
			}
		}
	}
	return true
}

// Role pins refer to already authenticated, independently supplied grant
// records. Comparing their exact projections here does not authenticate a
// caller-supplied digest or provision a reader.
func crossV6ProtectedRolePinMatches(p CrossV6ProtectedReaderPin, t *crossV6ReadTransport, h CrossSymbolHeadV1, role, purpose, action, plan string, nowMS int64) bool {
	return p.Role == role && p.Purpose == purpose && p.Scope == t.scope && p.Symbol == t.symbol && p.WriterID == t.writer && p.WriterID == h.WriterID &&
		p.WriterGeneration == h.WriterGeneration && p.LeaseSHA256 == h.LeaseSHA256 && p.ExpiresMS > nowMS &&
		p.Origin == t.base && p.ClientURI == t.clientURI && p.ServerURI == t.serverURI && p.ClientSPKISHA256 == t.clientSPKI && p.ServerSPKISHA256 == t.serverSPKI &&
		ownerModeIDsV3(p.GrantRef) && ownerModeDigestsV3(p.IndependentlyVerifiedGrantSHA256, p.LeaseSHA256) &&
		p.OriginalActionRef == action && p.OriginalPlanSHA256 == plan
}

// The independent CURRENT reader can return a valid but older authorized
// witness. The retained original must already be in the native history of
// the same account and the nine ordered source/Book heads. A generation
// advance is supported only as an independently pinned actual lease change;
// neither an old receipt nor a DNS/TLS identity implies it.
func crossV6CurrentAtOrAfterOriginal(current, after CrossCustodyWitnessV1) bool {
	if current.Scope != after.Scope || current.Revision < after.Revision || len(current.Sources) != 9 || len(after.Sources) != 9 ||
		current.Revision == after.Revision && current.CustodySHA256 != after.CustodySHA256 {
		return false
	}
	for j, old := range after.Sources {
		h := current.Sources[j]
		if h.Symbol != old.Symbol || h.SourceSequence < old.SourceSequence || h.BookSequence < old.BookSequence || h.WriterGeneration < old.WriterGeneration ||
			h.SourceSequence == old.SourceSequence && h.SourceSHA256 != old.SourceSHA256 ||
			h.BookSequence == old.BookSequence && h.BookSHA256 != old.BookSHA256 ||
			h.WriterGeneration == old.WriterGeneration && (h.WriterID != old.WriterID || h.LeaseSHA256 != old.LeaseSHA256) ||
			h.WriterGeneration > old.WriterGeneration && h.LeaseSHA256 == old.LeaseSHA256 {
			return false
		}
	}
	return true
}

func reviewCrossV6ProtectedOriginalAt(ctx context.Context, current *CrossV6CurrentReadClient, original *CrossV6OriginalReadClient, l CrossNativeReadLeaseV6, p CrossV6ProtectedOriginalProof, now func() int64) ([]byte, error) {
	fail := ErrUnknown
	if ctx == nil || ctx.Err() != nil || now == nil || !crossV6ProtectedOriginalSeparate(current, original) ||
		!current.transport.bound(l, CrossV6CurrentReadPath) || !original.transport.bound(l, CrossV6OriginalReadPath) ||
		!ownerModeDigestsV3(p.Transition.PlanSHA256, p.Transition.OriginalReceiptSHA256) ||
		p.CurrentRole.GrantRef == p.OriginalRole.GrantRef || p.CurrentRole.IndependentlyVerifiedGrantSHA256 == p.OriginalRole.IndependentlyVerifiedGrantSHA256 || len(p.Plan) == 0 || len(p.Plan) > 16384 || len(p.FeeTerms) > 8192 {
		return nil, fail
	}
	for _, raw := range [][]byte{p.Current, p.Before, p.After} {
		if len(raw) == 0 || len(raw) > crossBytesV1 {
			return nil, fail
		}
	}
	p.Current, p.Before, p.After, p.Plan, p.FeeTerms = bytes.Clone(p.Current), bytes.Clone(p.Before), bytes.Clone(p.After), bytes.Clone(p.Plan), bytes.Clone(p.FeeTerms)
	if p.Transition.HistoricalRelease != nil {
		h := *p.Transition.HistoricalRelease
		p.Transition.HistoricalRelease = &h
	}
	var q CrossReserveCancelPlanV1
	if !ownerModeDecodeV3(p.Plan, &q, 16384) || ownerModeDigestV3(p.Plan) != p.Transition.PlanSHA256 || q.Scope.Lane != "STOCK_NINE" ||
		q.Scope != p.Transition.Scope || q.Scope != p.CurrentPin.Scope || q.Scope != p.BeforePin.Scope || q.Scope != p.AfterPin.Scope ||
		!original.MatchesOriginal(q.Scope, q.Symbol, q.ActionRef, p.Transition.PlanSHA256) {
		return nil, fail
	}
	purpose := q.Kind
	switch q.Version {
	case 1:
		if purpose != CrossNativeReservePurposeV6 && purpose != CrossNativeCancelPurposeV6 {
			return nil, fail
		}
	case 2:
		if purpose != CrossNativeCancelPurposeV6 || p.Transition.HistoricalRelease == nil {
			return nil, fail
		}
		purpose = CrossNativeHistoricalCancelPurposeV6
	default:
		return nil, fail
	}
	t := now()
	h, a, err := CrossNativeExpectedTargetV6(p.Current, p.CurrentPin, q.Symbol, purpose, t)
	if err != nil || !l.Matches(p.CurrentPin.Scope, q.Symbol, h) ||
		!crossV6ProtectedRolePinMatches(p.CurrentRole, current.transport, h, "CURRENT", purpose, "", "", t) ||
		!crossV6ProtectedRolePinMatches(p.OriginalRole, original.transport, h, "ORIGINAL", purpose, q.ActionRef, p.Transition.PlanSHA256, t) {
		return nil, fail
	}
	_, b, err := CrossNativeExpectedTargetV6(p.Before, p.BeforePin, q.Symbol, purpose, t)
	if err != nil {
		return nil, fail
	}
	var retainedAfter CrossCustodyWitnessV1
	_, c, err := CrossNativeExpectedTargetV6(p.After, p.AfterPin, q.Symbol, purpose, t)
	if err != nil || !ownerModeDecodeV3(p.After, &retainedAfter, crossBytesV1) {
		return nil, fail
	}
	expiry := min(a, b, c, q.ExpiresMS, p.CurrentRole.ExpiresMS, p.OriginalRole.ExpiresMS)
	if t < 1 || q.ObservedMS > t || expiry <= t {
		return nil, fail
	}
	bound, stop := context.WithTimeout(ctx, time.Duration(min(int64(12000), expiry-t))*time.Millisecond)
	defer stop()
	currentRead := func() (CrossNativeReadbackV6, error) {
		if bound.Err() != nil || now() >= expiry {
			return CrossNativeReadbackV6{}, fail
		}
		raw, e := current.ReadCrossNativeCurrent(bound, l)
		if e != nil || bound.Err() != nil {
			return CrossNativeReadbackV6{}, fail
		}
		verified, e := VerifyCrossNativeCurrentReadbackV6(raw, p.Current, p.CurrentPin, q.Symbol, purpose, now())
		if e != nil || !crossV6CurrentAtOrAfterOriginal(verified.w, retainedAfter) {
			return CrossNativeReadbackV6{}, fail
		}
		return raw, nil
	}
	originalRead := func() (CrossNativeOriginalReadbackV6, error) {
		if bound.Err() != nil || now() >= expiry {
			return CrossNativeOriginalReadbackV6{}, fail
		}
		raw, e := original.ReadCrossNativeOriginal(bound, l)
		if e != nil || bound.Err() != nil {
			return CrossNativeOriginalReadbackV6{}, fail
		}
		if e = VerifyCrossNativeReserveCancelReadbackV6(p.Plan, p.FeeTerms, p.Before, p.After, raw, p.Transition, p.BeforePin, p.AfterPin, now()); e != nil {
			return CrossNativeOriginalReadbackV6{}, fail
		}
		r, ok := crossReceiptV1(raw.OriginalBytes)
		if !ok || r.RevenueRaw != 0 || r.TotalBeforeRaw != r.TotalAfterRaw {
			return CrossNativeOriginalReadbackV6{}, fail
		}
		return raw, nil
	}
	// Use the CURRENT head on both sides of the pair of independently
	// retained original reads. A restart, lease rotation or custody change
	// cannot slip between the final original validation and a stale head.
	pre, e := currentRead()
	if e != nil {
		return nil, fail
	}
	x, e := originalRead()
	if e != nil {
		return nil, fail
	}
	y, e := originalRead()
	if e != nil || !bytes.Equal(x.OriginalBytes, y.OriginalBytes) || !bytes.Equal(x.BeforeRoster, y.BeforeRoster) || !bytes.Equal(x.AfterRoster, y.AfterRoster) ||
		!bytes.Equal(x.BeforeHeads, y.BeforeHeads) || !bytes.Equal(x.AfterHeads, y.AfterHeads) {
		return nil, fail
	}
	post, e := currentRead()
	if e != nil || !bytes.Equal(pre.RosterBytes, post.RosterBytes) || !bytes.Equal(pre.HeadBytes, post.HeadBytes) || bound.Err() != nil || now() >= expiry {
		return nil, fail
	}
	return bytes.Clone(y.OriginalBytes), nil
}

// Capture the leaf actually installed by the existing protected fixed
// transport; an intended differently issued certificate can reuse a key.
func crossV6InstalledClientSPKI(h *http.Client) (string, bool) {
	t, ok := h.Transport.(*http.Transport)
	if !ok || t.TLSClientConfig == nil || len(t.TLSClientConfig.Certificates) != 1 || t.TLSClientConfig.Certificates[0].Leaf == nil {
		return "", false
	}
	spki := t.TLSClientConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo
	if len(spki) == 0 {
		return "", false
	}
	return ownerModeDigestV3(spki), true
}
