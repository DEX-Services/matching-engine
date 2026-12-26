package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
)

const (
	stockFeeBotRegistryReadDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_REGISTRY_READ_V1\n"
	stockFeeBotPublicationDomainV5  = "BITDX_FUTURES_STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL_V1\n"
)

type StockFeeBotOriginalPinsV5 struct {
	Approval     StockFeeBotOriginalApprovalPinsV5
	Enrollment   StockFeeBotEnrollmentPinsV5
	Binding      StockFeeBotOpenBindingPinsV5
	Registry     StockFeeBotOriginalRegistryPinsV5
	NativeOwners map[string]OwnerFeeSignerPinV1
	// Exact separately provisioned publication authority. Its ref/key
	// already appears in Enrollment.Publication. These fixed values are
	// independently configured, not selected from archive bytes.
	Destination string
	GrantEpoch  int64
}

type VerifiedStockFeeBotRetainedOriginalV5 struct {
	terminal StockFeeBotPositiveTerminalV5
	archive  string
}

func (v VerifiedStockFeeBotRetainedOriginalV5) Terminal() (StockFeeBotPositiveTerminalV5, string, bool) {
	t := v.terminal
	t.ChildLots = append([]StockFeeBotTerminalChildLotV5(nil), t.ChildLots...)
	return t, v.archive, ownerModeDigestsV3(v.archive)
}

type stockFeeBotRegistryReadV5 struct {
	Version                 int                          `json:"version"`
	Lane                    string                       `json:"lane"`
	ActorRole               string                       `json:"actorRole"`
	Root                    BotNativePriorRootIdentityV1 `json:"root"`
	LaneEnrollmentSHA256    string                       `json:"laneEnrollmentSha256"`
	SignerRef               string                       `json:"signerRef"`
	ApprovalRef             string                       `json:"approvalRef"`
	Nonce                   string                       `json:"nonce"`
	ObservedUnix            int64                        `json:"observedUnix"`
	ExpiresUnix             int64                        `json:"expiresUnix"`
	Scope                   StockFeeBotOpenScopeV5       `json:"scope"`
	Bytes                   StockFeeBotOpenBytesV5       `json:"bytes"`
	DurableChildClaimSHA256 string                       `json:"durableChildClaimSha256"`
	ClaimRegisteredUnix     int64                        `json:"claimRegisteredUnix"`
	Revision                int64                        `json:"revision"`
}
type stockFeeBotRegistryRecordV5 struct {
	Kind           string `json:"kind"`
	Revision       int64  `json:"revision"`
	Raw            []byte `json:"raw"`
	Signature      []byte `json:"signature"`
	Aux            []byte `json:"aux"`
	AuxSignature   []byte `json:"auxSignature"`
	Dispatch       []byte `json:"dispatch"`
	RegisteredUnix int64  `json:"registeredUnix"`
}
type stockFeeBotPublicationApprovalV5 struct {
	Version               int    `json:"version"`
	Kind                  string `json:"kind"`
	Lane                  string `json:"lane"`
	CustodyLane           string `json:"custodyLane"`
	ActorKind             string `json:"actorKind"`
	ReaderRole            string `json:"readerRole"`
	PlanRef               string `json:"planRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	GrantEvidenceSHA256   string `json:"grantEvidenceSha256"`
	BindingEvidenceSHA256 string `json:"bindingEvidenceSha256"`
	PriorDispatch         int64  `json:"priorDispatch"`
	Destination           string `json:"destination"`
	GrantEpoch            int64  `json:"grantEpoch"`
	SignerRef             string `json:"signerRef"`
	SignerKeySHA256       string `json:"signerKeySha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}

type stockFeeBotStockHeadV5 struct {
	SourceSequence          int64  `json:"sourceSequence"`
	BookSequence            int64  `json:"bookSequence"`
	DispatchNo              int64  `json:"dispatchNo"`
	SourceSHA256            string `json:"sourceSha256"`
	BookSHA256              string `json:"bookSha256"`
	SiblingProjectionSHA256 string `json:"siblingProjectionSha256"`
	ClearingSHA256          string `json:"clearingSha256"`
	WriterID                string `json:"writerId"`
	WriterGeneration        int64  `json:"writerGeneration"`
	LeaseSHA256             string `json:"leaseSha256"`
	BookOriginal            []byte `json:"bookOriginal,omitempty"`
}

func stockFeeBotHistoricalHeadsV5(preRaw, postRaw, targetPre, targetPost []byte, scope StockFeeBotOpenScopeV5, d StockFeeBotOriginalDigestsV5, affected []string) bool {
	stock := []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	if len(preRaw) == 0 || len(preRaw) > 12<<20 || len(postRaw) == 0 || len(postRaw) > 12<<20 ||
		ownerModeDigestV3(preRaw) != d.PreStockHeadsSHA256 || ownerModeDigestV3(postRaw) != d.PostStockHeadsSHA256 {
		return false
	}
	var pre, post map[string]json.RawMessage
	if !ownerModeReadObjectV3(preRaw, &pre, stock...) || !ownerModeReadObjectV3(postRaw, &post, stock...) {
		return false
	}
	keys := []string{"sourceSequence", "bookSequence", "dispatchNo", "sourceSha256", "bookSha256", "siblingProjectionSha256", "clearingSha256", "writerId", "writerGeneration", "leaseSha256"}
	current := scope.Head
	firstClearing := ""
	for _, symbol := range stock {
		var a, b stockFeeBotStockHeadV5
		read := func(raw []byte, dst *stockFeeBotStockHeadV5) bool {
			return ownerModeReadObjectV3(raw, dst, keys...) || ownerModeReadObjectV3(raw, dst, append(append([]string(nil), keys...), "bookOriginal")...)
		}
		if !read(pre[symbol], &a) || !read(post[symbol], &b) ||
			a.SourceSequence < 1 || a.SourceSequence == math.MaxInt64 || b.SourceSequence != a.SourceSequence+1 ||
			a.BookSequence < 1 || b.BookSequence < a.BookSequence || b.BookSequence-a.BookSequence > 1 ||
			(a.BookSequence == b.BookSequence) != (a.BookSHA256 == b.BookSHA256) || a.DispatchNo < 0 ||
			a.WriterGeneration < 1 || b.WriterGeneration != a.WriterGeneration || b.WriterID != a.WriterID || b.LeaseSHA256 != a.LeaseSHA256 ||
			!ownerModeIDsV3(a.WriterID) ||
			!ownerModeDigestsV3(a.SourceSHA256, b.SourceSHA256, a.BookSHA256, b.BookSHA256, a.LeaseSHA256,
				a.SiblingProjectionSHA256, b.SiblingProjectionSHA256, a.ClearingSHA256, b.ClearingSHA256) ||
			a.SourceSHA256 == b.SourceSHA256 || a.ClearingSHA256 != b.ClearingSHA256 {
			return false
		}
		if firstClearing == "" {
			firstClearing = a.ClearingSHA256
		}
		if a.ClearingSHA256 != firstClearing {
			return false
		}
		if symbol == current.Symbol {
			if a.DispatchNo != d.PreDispatch || b.DispatchNo != d.DispatchNo || a.SourceSequence != current.SourceSequence || a.BookSequence != current.BookSequence ||
				a.SourceSHA256 != current.SourceSHA256 || a.BookSHA256 != current.BookSHA256 || a.SourceSHA256 != d.PreSourceSHA256 || a.BookSHA256 != d.PreBookSHA256 ||
				b.SourceSHA256 != d.PostSourceSHA256 || b.BookSHA256 != d.PostBookSHA256 ||
				a.WriterID != current.WriterID || a.WriterGeneration != current.WriterGeneration || a.LeaseSHA256 != current.LeaseSHA256 {
				return false
			}
			if len(a.BookOriginal) != 0 || len(b.BookOriginal) != 0 {
				return false
			}
		} else if a.DispatchNo != b.DispatchNo || a.SiblingProjectionSHA256 != b.SiblingProjectionSHA256 {
			return false
		} else if a.BookSHA256 == b.BookSHA256 {
			if len(a.BookOriginal) != 0 || len(b.BookOriginal) != 0 {
				return false
			}
		} else if !MatchStockFeeBotSiblingBookCustodyOnlyV5(StockFeeBotSiblingBookProofV5{
			ReleaseRef: current.ReleaseRef, ReleaseEpoch: current.ReleaseEpoch, Symbol: symbol, TargetSymbol: current.Symbol,
			BeforeSHA256: a.BookSHA256, AfterSHA256: b.BookSHA256, BeforeSequence: a.BookSequence, AfterSequence: b.BookSequence,
			BeforeBook: a.BookOriginal, AfterBook: b.BookOriginal, TargetPreSource: targetPre, TargetPostSource: targetPost,
			TargetPreSourceSHA256: d.PreSourceSHA256, TargetPostSourceSHA256: d.PostSourceSHA256, AffectedOwners: affected,
		}) {
			return false
		}
	}
	return true
}

func stockFeeBotReadRawV5(raw []byte) (StockFeeBotOriginalReadV5, bool) {
	var r StockFeeBotOriginalReadV5
	keys := []string{"version", "kind", "lane", "custodyLane", "actorKind", "readerRole", "planRef", "scope", "approvalOriginal", "approvalSignature", "laneEnrollmentOriginal", "laneEnrollmentSignature",
		"dispatchOriginal", "checkpointOriginal", "checkpointSignature", "grantOriginal", "grantSignature", "bindingOriginal", "bindingSignature", "registryReadOriginal", "registryReadSignature", "registrySnapshotOriginal",
		"publicationApprovalOriginal", "publicationSignature", "preSourceOriginal", "preBookOriginal", "postSourceOriginal", "postBookOriginal", "preStockHeadsOriginal", "postStockHeadsOriginal",
		"outcomeOriginal", "eventOriginal", "conservationOriginal", "terminalOriginal", "economicReaderOriginal", "currentCheckpointOriginal", "currentCheckpointSignature", "currentSourceOriginal", "currentBookOriginal"}
	ok := len(raw) > 0 && len(raw) <= stockFeeBotOriginalMaxV5 && ownerModeReadObjectV3(raw, &r, keys...)
	return r, ok
}

func stockFeeBotOriginalScopedRolesV5(p StockFeeBotOriginalPinsV5, scope StockFeeBotOpenScopeV5, m []OwnerFeeSignerPinV1) bool {
	x := p.Enrollment
	c := p.Approval.Current.Head
	reviewer, checkpoint := p.Approval.Reviewer, p.Approval.CurrentCheckpoint
	for _, reserved := range []string{StockFeeBotNativeExecutorRoleV5, StockFeeBotOriginalReaderRoleV5, StockFeeBotPublicationRoleV5, "bitdx_futures_v2_wallet_authority"} {
		if c.WriterID == reserved || reviewer.Ref == reserved || checkpoint.Ref == reserved {
			return false
		}
	}
	if reviewer.Ref == scope.Head.WriterID || reviewer.Ref == c.WriterID || reviewer.Ref == scope.WorkerID ||
		checkpoint.Ref == scope.Head.WriterID || checkpoint.Ref == c.WriterID || checkpoint.Ref == scope.WorkerID || c.WriterID == scope.WorkerID ||
		c.WriterGeneration < scope.Head.WriterGeneration ||
		(c.WriterGeneration == scope.Head.WriterGeneration && (c.WriterID != scope.Head.WriterID || c.LeaseSHA256 != scope.Head.LeaseSHA256)) ||
		(c.WriterGeneration > scope.Head.WriterGeneration && c.LeaseSHA256 == scope.Head.LeaseSHA256) ||
		(checkpoint.Ref == x.Checkpoint.Ref) != bytes.Equal(checkpoint.Key, x.Checkpoint.Key) ||
		x.Checkpoint.Ref == c.WriterID || x.Checkpoint.Ref == reviewer.Ref || bytes.Equal(x.Checkpoint.Key, reviewer.Key) {
		return false
	}
	others := append([]OwnerFeeSignerPinV1{x.Enrollment, x.Grant, x.Binding, x.RegistryReader, x.Owner, x.Policy, x.CurrentRecipient, x.Publication}, m...)
	registry := p.Registry.signers()
	refs, keys := map[string]bool{}, map[string]bool{}
	for _, old := range append(append([]OwnerFeeSignerPinV1{x.Checkpoint}, others...), reviewer, checkpoint) {
		refs[old.Ref] = true
		keys[ownerModeDigestV3(old.Key)] = true
	}
	for _, old := range registry {
		d := ownerModeDigestV3(old.Key)
		if !feeSignerPinGoodV1(old) || old.Ref == scope.Head.WriterID || old.Ref == scope.WorkerID || refs[old.Ref] || keys[d] {
			return false
		}
		refs[old.Ref] = true
		keys[d] = true
	}
	others = append(others, registry...)
	for _, old := range others {
		if old.Ref == c.WriterID || old.Ref == reviewer.Ref || old.Ref == checkpoint.Ref ||
			bytes.Equal(old.Key, reviewer.Key) || bytes.Equal(old.Key, checkpoint.Key) {
			return false
		}
	}
	return true
}

func stockFeeBotMatchRegistryReadV5(r StockFeeBotOriginalReadV5, q AtomicFeeV5CurrentOpenRequest, p OwnerFeePlanV1,
	pin OwnerFeeSignerPinV1, registry StockFeeBotOriginalRegistryPinsV5, d StockFeeBotOriginalDigestsV5) bool {
	var v stockFeeBotRegistryReadV5
	if len(r.RegistryReadOriginal) > 16384 || len(r.RegistryReadSignature) != 64 ||
		ownerModeDigestV3(append(bytes.Clone(r.RegistryReadOriginal), r.RegistryReadSignature...)) != d.RegistryReadProofSHA256 ||
		!ownerModeDecodeV3(r.RegistryReadOriginal, &v, 16384) ||
		!feeVerifyV1(pin, stockFeeBotRegistryReadDomainV5, r.RegistryReadOriginal, r.RegistryReadSignature) {
		return false
	}
	s := r.Scope
	s.RegistryReadProofSHA256 = ""
	if v.Version != 1 || v.Lane != OwnerFeeLaneV1 || v.ActorRole != StockFeeBotNativeExecutorRoleV5 || v.Root != s.Root ||
		v.Scope != s || v.SignerRef != pin.Ref || v.LaneEnrollmentSHA256 != d.LaneEnrollmentSHA256 || v.ApprovalRef != s.RegistryReaderApprovalRef ||
		!ownerModeIDsV3(v.Nonce) || v.Bytes != StockFeeBotOpeningBytesV5(r.DispatchOriginal, q, p) || v.DurableChildClaimSHA256 != d.DurableChildClaimSHA256 ||
		v.ExpiresUnix != s.RegistryReadExpiresUnix || v.ExpiresUnix <= d.DecisionUnix || v.ObservedUnix > d.DecisionUnix ||
		v.ClaimRegisteredUnix > v.ObservedUnix || v.ClaimRegisteredUnix <= max(s.ChildRegisteredUnix, s.WorkerRegisteredUnix) ||
		v.Revision < 4 || v.Revision > 256 || len(r.RegistrySnapshotOriginal) > 14<<20 || ownerModeDigestV3(r.RegistrySnapshotOriginal) != d.RegistrySnapshotSHA256 {
		return false
	}
	var rows []stockFeeBotRegistryRecordV5
	if !ownerModeDecodeV3(r.RegistrySnapshotOriginal, &rows, 14<<20) || len(rows) != int(v.Revision) || rows[0].Kind != "ROOT" ||
		!bytes.Equal(rows[0].Raw, r.LaneEnrollmentOriginal) || !bytes.Equal(rows[0].Signature, r.LaneEnrollmentSignature) {
		return false
	}
	if !stockFeeBotVerifyOldRegistryRowsV5(registry, rows, r.Scope, v, q.Plan, p, d.DecisionUnix) {
		return false
	}
	var observed int64
	for i, row := range rows {
		if row.Revision != int64(i+1) || row.RegisteredUnix < 1 || row.RegisteredUnix < observed || len(row.Raw) == 0 || len(row.Signature) != 64 {
			return false
		}
		observed = row.RegisteredUnix
	}
	claim := rows[len(rows)-1]
	return claim.Kind == "CLAIM" && claim.RegisteredUnix == v.ClaimRegisteredUnix &&
		bytes.Equal(claim.Dispatch, r.DispatchOriginal) && len(claim.Aux) == 0 && len(claim.AuxSignature) == 0 &&
		ownerModeDigestV3(append(bytes.Clone(claim.Raw), claim.Signature...)) == d.DurableChildClaimSHA256
}

func stockFeeBotMatchPublicationV5(r StockFeeBotOriginalReadV5, p StockFeeBotOriginalPinsV5, d StockFeeBotOriginalDigestsV5, q AtomicFeeV5CurrentOpenRequest, i OwnerModePlanV3) bool {
	var g stockFeeBotPublicationApprovalV5
	var event stockFeeBotOriginalEventV5
	s := r.Scope.Root
	pin := p.Enrollment.Publication
	return len(r.PublicationApprovalOriginal) <= 8192 &&
		ownerModeDecodeV3(r.PublicationApprovalOriginal, &g, 8192) &&
		feeReadOutcomeObjectV1(r.EventOriginal, &event, []string{"version", "lane", "custodyLane", "kind", "actorKind", "releaseRef", "releaseEpoch", "symbol", "destination", "grantEpoch", "dispatchNo", "planRef", "outerPlanSha256", "outcomeSha256", "grantEvidenceSha256", "bindingEvidenceSha256", "writerId", "writerGeneration"}, nil) &&
		g.Version == 5 && g.Kind == "STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL" && g.Lane == OwnerFeeLaneV1 && g.CustodyLane == "STOCK_NINE" &&
		g.ActorKind == "STOCK_FEE_V5_BOT" && g.ReaderRole == StockFeeBotPublicationRoleV5 && g.PlanRef == r.PlanRef &&
		g.ReleaseRef == s.ReleaseRef && g.ReleaseEpoch == s.ReleaseEpoch && g.Symbol == s.Symbol &&
		g.OuterPlanSHA256 == ownerModeDigestV3(q.Plan) && g.GrantEvidenceSHA256 == d.GrantEvidenceSHA256 && g.BindingEvidenceSHA256 == d.BindingEvidenceSHA256 &&
		g.PriorDispatch == d.PreDispatch && g.Destination == p.Destination && event.Destination == p.Destination && g.GrantEpoch == p.GrantEpoch && event.GrantEpoch == p.GrantEpoch &&
		g.SignerRef == pin.Ref && g.SignerKeySHA256 == ownerModeDigestV3(pin.Key) && g.ObservedUnix >= i.ObservedUnix && g.ObservedUnix <= d.DecisionUnix &&
		g.ExpiresUnix > d.DecisionUnix && g.ExpiresUnix <= 999999999999 &&
		feeVerifyV1(pin, stockFeeBotPublicationDomainV5, r.PublicationApprovalOriginal, r.PublicationSignature)
}

func stockFeeBotMatchReadEconomicsV5(r StockFeeBotOriginalReadV5, a StockFeeBotOriginalApprovalV5,
	p OwnerFeePlanV1, i OwnerModePlanV3, q AtomicFeeV5CurrentOpenRequest, recipient OwnerFeeSignerPinV1) (OwnerFeeVerifiedRecoveryV5, bool) {
	var empty OwnerFeeVerifiedRecoveryV5
	var e ownerFeeRecoveryReadV5
	d, h := a.Original, a.Current.Head
	if len(r.EconomicReaderOriginal) > ownerFeeRecoveryReadMaxV5 || !ownerModeReadObjectV3(r.EconomicReaderOriginal, &e,
		"version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "outerPlanSha256", "outcomeSha256", "outcomeBytes",
		"preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256",
		"postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256", "conservationBytes", "conservationSha256") ||
		e.Version != 5 || e.Lane != OwnerFeeLaneV1 || e.ReleaseRef != h.ReleaseRef || e.ReleaseEpoch != h.ReleaseEpoch || e.Symbol != h.Symbol ||
		e.WriterID != h.WriterID || e.WriterGeneration != h.WriterGeneration || e.OuterPlanSHA256 != ownerModeDigestV3(q.Plan) ||
		e.OutcomeSHA256 != d.OutcomeSHA256 || e.ConservationSHA256 != d.ConservationSHA256 ||
		e.PreSourceSequence != i.CheckpointSequence || e.PreBookSequence != i.BookSequence || e.PreSourceSHA256 != d.PreSourceSHA256 || e.PreBookSHA256 != d.PreBookSHA256 ||
		e.PostSourceSHA256 != d.PostSourceSHA256 || e.PostBookSHA256 != d.PostBookSHA256 ||
		e.PreSourceSequence == math.MaxInt64 || e.PostSourceSequence != e.PreSourceSequence+1 ||
		e.PostBookSequence < e.PreBookSequence || e.PostBookSequence-e.PreBookSequence > 1 || (e.PostBookSequence == e.PreBookSequence) != (e.PostBookSHA256 == e.PreBookSHA256) ||
		e.CurrentSourceSequence != h.SourceSequence || e.CurrentBookSequence != h.BookSequence || e.CurrentSourceSHA256 != h.SourceSHA256 || e.CurrentBookSHA256 != h.BookSHA256 ||
		e.CurrentSourceSequence < e.PostSourceSequence || e.CurrentBookSequence < e.PostBookSequence ||
		e.CurrentBookSequence-e.PostBookSequence > e.CurrentSourceSequence-e.PostSourceSequence ||
		(e.CurrentSourceSequence == e.PostSourceSequence && e.WriterGeneration == i.WriterGeneration && e.CurrentSourceSHA256 != e.PostSourceSHA256) ||
		(e.CurrentBookSequence == e.PostBookSequence && e.CurrentBookSHA256 != e.PostBookSHA256) {
		return empty, false
	}
	for _, raw := range []struct {
		encoded string
		n       int
		actual  []byte
	}{
		{e.OutcomeBytes, ownerFeeOutcomeMaxV1, r.OutcomeOriginal}, {e.PostSourceBytes, ownerFeeRecoverySourceMaxV5, r.PostSourceOriginal},
		{e.PostBookBytes, ownerModeMaxRecoveryBookV3, r.PostBookOriginal}, {e.ConservationBytes, ownerFeeRecoveryConservationMaxV5, r.ConservationOriginal},
	} {
		decoded, ok := ownerModeRecoveryB64V3(raw.encoded, raw.n)
		if !ok || !bytes.Equal(decoded, raw.actual) {
			return empty, false
		}
	}
	o, err := decodeOwnerFeeOutcomeRecipientModeV1(r.OutcomeOriginal, q.Plan, true)
	if err != nil || o.DecisionUnix != d.DecisionUnix || o.Outcome != "COMMITTED" {
		return empty, false
	}
	images, ok := readOwnerFeeNativeImagesModeV5(i, e, r.PostBookOriginal, r.PostSourceOriginal, true, true)
	auth := OwnerFeeCurrentRecipientRecoveryPinV5{OriginalRecipientSigner: recipient, OriginalLeaseSHA256: r.Scope.Head.LeaseSHA256}
	if !ok || !verifyOwnerFeeCurrentConservationV5(auth, q.Plan, r.OutcomeOriginal, p, i, o, e, r.ConservationOriginal, images) {
		return empty, false
	}
	// This manifest is private construction from the already authenticated
	// actor-specific approval. It is not an OWNER signature, capability, or
	// substitute for the protected native historical ORIGINAL envelope.
	m := OwnerFeeRecoveryManifestV5{Version: 5, Lane: OwnerFeeLaneV1, SignerRef: a.ReviewerRef,
		ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: h.CheckpointRef,
		OrderID: i.Intent.OrderID, OuterPlanSHA256: e.OuterPlanSHA256, InnerPlanSHA256: p.InnerPlanSHA256, OutcomeSHA256: e.OutcomeSHA256, ConservationSHA256: e.ConservationSHA256,
		ReaderSHA256: d.EconomicReaderSHA256, PreSourceSequence: e.PreSourceSequence, PreBookSequence: e.PreBookSequence, PreSourceSHA256: e.PreSourceSHA256, PreBookSHA256: e.PreBookSHA256,
		PostSourceSequence: e.PostSourceSequence, PostBookSequence: e.PostBookSequence, PostSourceSHA256: e.PostSourceSHA256, PostBookSHA256: e.PostBookSHA256,
		CurrentSourceSequence: e.CurrentSourceSequence, CurrentBookSequence: e.CurrentBookSequence, CurrentSourceSHA256: e.CurrentSourceSHA256, CurrentBookSHA256: e.CurrentBookSHA256,
		ObservedUnix: a.ObservedUnix, ExpiresUnix: a.ExpiresUnix}
	return OwnerFeeVerifiedRecoveryV5{manifest: m, original: bytes.Clone(r.OutcomeOriginal)}, true
}

func stockFeeBotOriginalSourcePrefixV5(r StockFeeBotOriginalReadV5, a StockFeeBotOriginalApprovalV5, i OwnerModePlanV3, planSHA string) bool {
	var before, after, current ownerFeeRecoverySourceV5
	keys := []string{"version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256",
		"custody", "positions", "feeRecipients", "effects", "feePostings", "outcomes", "outbox"}
	d, h := a.Original, a.Current.Head
	s := r.Scope.Head
	if !ownerModeReadObjectV3(r.PreSourceOriginal, &before, keys...) || !ownerModeReadObjectV3(r.PostSourceOriginal, &after, keys...) ||
		!ownerModeReadObjectV3(r.CurrentSourceOriginal, &current, keys...) {
		return false
	}
	for _, v := range []ownerFeeRecoverySourceV5{before, after, current} {
		if v.Version != 5 || v.Lane != OwnerFeeLaneV1 || v.ReleaseRef != s.ReleaseRef || v.ReleaseEpoch != s.ReleaseEpoch || v.Symbol != s.Symbol ||
			v.Outbox == nil || len(v.Outbox) > 2048 {
			return false
		}
	}
	if before.WriterID != s.WriterID || before.WriterGeneration != s.WriterGeneration || before.BookSHA256 != d.PreBookSHA256 ||
		before.SourceSequence != s.SourceSequence || before.BookSequence != s.BookSequence ||
		current.WriterID != h.WriterID || current.WriterGeneration != h.WriterGeneration || current.BookSHA256 != h.BookSHA256 ||
		current.SourceSequence != h.SourceSequence || current.BookSequence != h.BookSequence ||
		int64(len(before.Outbox)) != d.PreDispatch || int64(len(after.Outbox)) != d.DispatchNo || int64(len(current.Outbox)) != a.Current.DispatchNo ||
		len(before.Outbox)+1 != len(after.Outbox) || len(after.Outbox) > len(current.Outbox) {
		return false
	}
	// A writer rotation can change only its metadata at an unchanged
	// source sequence, not custody, effects, positions or fees.
	if current.SourceSequence == after.SourceSequence {
		var l, n map[string]json.RawMessage
		if json.Unmarshal(r.PostSourceOriginal, &l) != nil || json.Unmarshal(r.CurrentSourceOriginal, &n) != nil {
			return false
		}
		for _, k := range []string{"writerId", "writerGeneration"} {
			delete(l, k)
			delete(n, k)
		}
		left, le := json.Marshal(l)
		right, re := json.Marshal(n)
		if le != nil || re != nil || !bytes.Equal(left, right) {
			return false
		}
	}
	type eventDigest struct {
		Plan  string `json:"outerPlanSha256"`
		Event string `json:"eventSha256"`
	}
	compare := func(raw json.RawMessage) (eventDigest, bool) {
		var row eventDigest
		ok := ownerModeReadObjectV3(raw, &row, "outerPlanSha256", "eventSha256") && ownerModeDigestsV3(row.Plan, row.Event)
		return row, ok
	}
	seenPlans := make(map[string]bool, len(current.Outbox))
	seenEvents := make(map[string]bool, len(current.Outbox))
	for n, raw := range current.Outbox {
		row, ok := compare(raw)
		if !ok || seenPlans[row.Plan] || seenEvents[row.Event] {
			return false
		}
		seenPlans[row.Plan], seenEvents[row.Event] = true, true
		if n < len(after.Outbox) {
			old, ok := compare(after.Outbox[n])
			if !ok || old != row {
				return false
			}
		}
		if n < len(before.Outbox) {
			old, ok := compare(before.Outbox[n])
			if !ok || old != row {
				return false
			}
		}
		if n == len(before.Outbox) && (row.Event != d.EventSHA256 || row.Plan != planSHA) {
			return false
		}
	}
	// Parse the independently signed current images in the existing closed
	// native V5 body format. This is a projection only: copying the writer
	// coordinates onto a validation value cannot create a plan/authorization.
	i.WriterID, i.WriterGeneration = h.WriterID, h.WriterGeneration
	_, ok := readOwnerFeeNativeImagesModeV5(i, ownerFeeRecoveryReadV5{PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostBookSHA256: h.BookSHA256},
		r.CurrentBookOriginal, r.CurrentSourceOriginal, false, true)
	return ok
}

// VerifyStockFeeBotRetainedOriginalV5 authenticates one already committed
// paid V5 BOT opening for historical reconciliation. There is no executor,
// publication cursor, writable credential, or success on an invalid or
// unconfirmed proof. Native role/key custody remains independently required.
func VerifyStockFeeBotRetainedOriginalV5(p StockFeeBotOriginalPinsV5, readRaw, approvalRaw, approvalSig []byte, now int64) (VerifiedStockFeeBotRetainedOriginalV5, error) {
	fail := func() (VerifiedStockFeeBotRetainedOriginalV5, error) {
		return VerifiedStockFeeBotRetainedOriginalV5{}, ErrOwnerModeInvalidV3
	}
	if len(readRaw) == 0 || len(readRaw) > stockFeeBotOriginalMaxV5 || !ownerModeIDsV3(p.Destination) || p.GrantEpoch < 1 ||
		len(p.NativeOwners) < 2 || len(p.NativeOwners) > 65 {
		return fail()
	}
	readRaw, approvalRaw, approvalSig = bytes.Clone(readRaw), bytes.Clone(approvalRaw), bytes.Clone(approvalSig)
	// Take owned, separately admitted keys. A response cannot pick any
	// trust root, actor/session, owner's key, or current head from its bytes.
	owned := func(x OwnerFeeSignerPinV1) OwnerFeeSignerPinV1 { x.Key = bytes.Clone(x.Key); return x }
	owners := make(map[string]OwnerFeeSignerPinV1, len(p.NativeOwners))
	for id, k := range p.NativeOwners {
		if !ownerModeIDsV3(id) || !feeSignerPinGoodV1(k) {
			return fail()
		}
		owners[id] = owned(k)
	}
	p.Approval.Reviewer, p.Approval.CurrentCheckpoint = owned(p.Approval.Reviewer), owned(p.Approval.CurrentCheckpoint)
	en := p.Enrollment
	en.Enrollment, en.Grant, en.Binding, en.RegistryReader = owned(en.Enrollment), owned(en.Grant), owned(en.Binding), owned(en.RegistryReader)
	en.Owner, en.Policy, en.CurrentRecipient, en.Checkpoint, en.Publication = owned(en.Owner), owned(en.Policy), owned(en.CurrentRecipient), owned(en.Checkpoint), owned(en.Publication)
	p.Binding.Grant, p.Binding.Binding = owned(p.Binding.Grant), owned(p.Binding.Binding)
	p.Registry.Inception, p.Registry.Physical, p.Registry.Child, p.Registry.Claim = owned(p.Registry.Inception), owned(p.Registry.Physical), owned(p.Registry.Child), owned(p.Registry.Claim)
	p.Enrollment = en
	a, err := VerifyStockFeeBotOriginalReviewApprovalV5(p.Approval, approvalRaw, approvalSig, now)
	if err != nil {
		return fail()
	}
	r, ok := stockFeeBotReadRawV5(readRaw)
	d := a.Original
	h := a.Current.Head
	if !ok || r.Version != 5 || r.Kind != StockFeeBotOriginalReadKindV5 || r.Lane != OwnerFeeLaneV1 || r.CustodyLane != "STOCK_NINE" ||
		r.ActorKind != "STOCK_FEE_V5_BOT" || r.ReaderRole != StockFeeBotOriginalReaderRoleV5 || r.PlanRef != a.PlanRef || !r.Scope.valid() ||
		r.Scope != p.Binding.Scope || r.Scope.Root.RootSHA256 != d.RootSHA256 || r.Scope.LaneEnrollmentSHA256 != d.LaneEnrollmentSHA256 ||
		r.Scope.RegistryReadProofSHA256 != d.RegistryReadProofSHA256 || r.Scope.RegistrySnapshotSHA256 != d.RegistrySnapshotSHA256 ||
		r.Scope.Root.ReleaseRef != h.ReleaseRef || r.Scope.Root.ReleaseEpoch != h.ReleaseEpoch || r.Scope.Root.Symbol != h.Symbol || r.Scope.Head.CheckpointRef == h.CheckpointRef ||
		!bytes.Equal(r.ApprovalOriginal, approvalRaw) || !bytes.Equal(r.ApprovalSignature, approvalSig) {
		return fail()
	}
	for _, row := range []struct {
		raw      []byte
		max      int
		expected string
	}{
		{r.LaneEnrollmentOriginal, 16384, d.LaneEnrollmentSHA256}, {r.LaneEnrollmentSignature, 64, d.LaneEnrollmentSignatureSHA256},
		{r.DispatchOriginal, 2 << 20, d.DispatchSHA256}, {r.CheckpointOriginal, 8192, d.CheckpointSHA256}, {r.CheckpointSignature, 64, d.CheckpointSignatureSHA256},
		{r.RegistrySnapshotOriginal, 14 << 20, d.RegistrySnapshotSHA256}, {r.PublicationApprovalOriginal, 8192, d.PublicationApprovalSHA256},
		{r.PublicationSignature, 64, d.PublicationSignatureSHA256}, {r.TerminalOriginal, stockFeeBotPositiveTerminalMaxV5, d.TerminalSHA256},
		{r.OutcomeOriginal, ownerFeeOutcomeMaxV1, d.OutcomeSHA256}, {r.EventOriginal, 8192, d.EventSHA256}, {r.ConservationOriginal, ownerFeeRecoveryConservationMaxV5, d.ConservationSHA256},
		{r.PreSourceOriginal, ownerFeeRecoverySourceMaxV5, d.PreSourceSHA256}, {r.PreBookOriginal, ownerModeMaxRecoveryBookV3, d.PreBookSHA256},
		{r.PostSourceOriginal, ownerFeeRecoverySourceMaxV5, d.PostSourceSHA256}, {r.PostBookOriginal, ownerModeMaxRecoveryBookV3, d.PostBookSHA256},
		{r.EconomicReaderOriginal, ownerFeeRecoveryReadMaxV5, d.EconomicReaderSHA256},
		{r.CurrentCheckpointOriginal, 8192, a.Current.CheckpointSHA256}, {r.CurrentCheckpointSignature, 64, a.Current.CheckpointSignatureSHA256},
		{r.CurrentSourceOriginal, ownerFeeRecoverySourceMaxV5, h.SourceSHA256}, {r.CurrentBookOriginal, ownerModeMaxRecoveryBookV3, h.BookSHA256},
	} {
		if len(row.raw) == 0 || len(row.raw) > row.max || ownerModeDigestV3(row.raw) != row.expected {
			return fail()
		}
	}
	t, ok := stockFeeBotPositiveTerminalShapeV5(r.TerminalOriginal)
	if !ok || t.Scope != r.Scope || t.PlanRef != a.PlanRef || t.NativeTxID != d.NativeTxID || t.DecisionUnix != d.DecisionUnix ||
		t.PreDispatch != d.PreDispatch || t.DispatchNo != d.DispatchNo {
		return fail()
	}

	var q AtomicFeeV5CurrentOpenRequest
	if !ownerModeDecodeV3(r.DispatchOriginal, &q, 2<<20) || q.Symbol != h.Symbol || !bytes.Equal(q.CheckpointManifest, r.CheckpointOriginal) ||
		!bytes.Equal(q.CheckpointSignature, r.CheckpointSignature) {
		return fail()
	}
	proof, err := VerifyOwnerFeeCurrentRecipientProofV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, en.CurrentRecipient, r.Scope.Head.LeaseSHA256, d.DecisionUnix)
	if err != nil {
		return fail()
	}
	f, err := proof.Plan()
	if err != nil {
		return fail()
	}
	i, err := DecodeOwnerModePlanV3(f.InnerPlan)
	if err != nil || i.Intent.OwnerID != r.Scope.Root.OwnerID || i.PlanRef != r.PlanRef || i.Intent.QtyRaw != t.RequestedRaw ||
		i.MatchableQtyRaw != t.FilledRaw || i.Intent.ReduceOnly || i.Intent.PostOnly || len(q.InnerMakers) != len(i.Fills) ||
		len(i.Fills) == 0 || len(i.Fills) > 64 || d.DecisionUnix < i.ObservedUnix || d.DecisionUnix >= i.ExpiresUnix {
		return fail()
	}
	owner := owners[i.Intent.OwnerID]
	if owner.Ref != en.Owner.Ref || !bytes.Equal(owner.Key, en.Owner.Key) ||
		p.Binding.Grant.Ref != en.Grant.Ref || !bytes.Equal(p.Binding.Grant.Key, en.Grant.Key) ||
		p.Binding.Binding.Ref != en.Binding.Ref || !bytes.Equal(p.Binding.Binding.Key, en.Binding.Key) {
		return fail()
	}
	if !proof.VerifyPlanProof(OwnerFeePlanProofV1{OwnerSignature: q.OuterOwnerSignature, PolicySignature: q.OuterPolicySignature,
		TakerTermsSignature: q.TakerTermsSignature, Makers: q.FeeMakers}, en.Policy, en.Checkpoint, owners, d.DecisionUnix) ||
		!feeVerifyV1(owner, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", f.InnerPlan, q.InnerOwnerSignature) ||
		!feeVerifyV1(en.Policy, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", f.InnerPlan, q.InnerPolicySignature) ||
		!feeVerifyV1(en.Checkpoint, OwnerFeeCheckpointDomainV5, r.CheckpointOriginal, r.CheckpointSignature) {
		return fail()
	}
	used := map[string]bool{i.Intent.OwnerID: true}
	makers := make([]OwnerFeeSignerPinV1, 0, len(i.Fills))
	for n, fill := range i.Fills {
		x := q.InnerMakers[n]
		maker := owners[fill.MakerOwnerID]
		if x.EffectID != fill.Effect.EffectID || !feeVerifyV1(maker, "BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+x.EffectID+"\n"+fill.MakerOwnerID+"\n", f.InnerPlan, x.Signature) {
			return fail()
		}
		used[fill.MakerOwnerID] = true
		makers = append(makers, maker)
	}
	if len(used) != len(owners) || !stockFeeBotOriginalScopedRolesV5(p, r.Scope, makers) {
		return fail()
	}
	en.Makers = makers
	if _, err = VerifyStockFeeBotEnrollmentOriginalV5(en, r.Scope, i.Intent.QtyRaw, r.LaneEnrollmentOriginal, r.LaneEnrollmentSignature, d.DecisionUnix); err != nil {
		return fail()
	}
	binding, err := VerifyStockFeeBotOpenBindingV5(p.Binding, r.DispatchOriginal, r.GrantOriginal, r.GrantSignature, r.BindingOriginal, r.BindingSignature, d.DecisionUnix)
	if err != nil {
		return fail()
	}
	g, b, gs, bs, ok := binding.Manifest()
	oldCP, err := proof.DecodeCheckpoint(r.CheckpointOriginal)
	if !ok || err != nil || gs != d.GrantEvidenceSHA256 || bs != d.BindingEvidenceSHA256 || g.ExpiresUnix > min(proof.ExpiryUnix(), oldCP.ExpiresUnix) ||
		b.ExpiresUnix <= d.DecisionUnix || oldCP.ExpiresUnix <= d.DecisionUnix ||
		!stockFeeBotMatchRegistryReadV5(r, q, f, en.RegistryReader, p.Registry, d) || !stockFeeBotMatchPublicationV5(r, p, d, q, i) {
		return fail()
	}

	var cp OwnerFeeCheckpointManifestV5
	if !ownerModeDecodeV3(r.CurrentCheckpointOriginal, &cp, 8192) || !feeVerifyV1(p.Approval.CurrentCheckpoint, OwnerFeeCheckpointDomainV5, r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature) ||
		cp.Version != 5 || cp.Lane != OwnerFeeLaneV1 || cp.CheckpointRef != h.CheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol ||
		cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.SourceSequence || cp.BookSequence != h.BookSequence ||
		cp.SourceSHA256 != h.SourceSHA256 || cp.BookSHA256 != h.BookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > a.ObservedUnix || cp.ExpiresUnix < a.ExpiresUnix ||
		cp.ExpiresUnix <= now || !stockFeeBotOriginalSourcePrefixV5(r, a, i, ownerModeDigestV3(q.Plan)) {
		return fail()
	}
	economic, ok := stockFeeBotMatchReadEconomicsV5(r, a, f, i, q, en.CurrentRecipient)
	affected, exact := stockFeeBotMatchTargetSharedFactsV5(r, i)
	if !ok || !exact || !stockFeeBotHistoricalHeadsV5(r.PreStockHeadsOriginal, r.PostStockHeadsOriginal, r.PreSourceOriginal, r.PostSourceOriginal, r.Scope, d, affected) ||
		MatchStockFeeBotPositiveTerminalEconomicsV5(binding, economic, q.Plan, r.EconomicReaderOriginal, r.PreSourceOriginal, r.EventOriginal, r.TerminalOriginal) != nil {
		return fail()
	}
	return VerifiedStockFeeBotRetainedOriginalV5{t, ownerModeDigestV3(readRaw)}, nil
}

// Match originating release-wide custody and fee recipients to the exact
// ordered, already economically verified native effect facts. This closes
// the before/after edges used to explain sibling Book changes.
func stockFeeBotMatchTargetSharedFactsV5(r StockFeeBotOriginalReadV5, i OwnerModePlanV3) ([]string, bool) {
	fail := func() ([]string, bool) { return nil, false }
	var before, after ownerFeeRecoverySourceV5
	var witness ownerFeeCurrentConservationV5
	srcKeys := []string{"version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "feeRecipients", "effects", "feePostings", "outcomes", "outbox"}
	if !ownerModeReadObjectV3(r.PreSourceOriginal, &before, srcKeys...) || !ownerModeReadObjectV3(r.PostSourceOriginal, &after, srcKeys...) ||
		!ownerModeReadObjectV3(r.ConservationOriginal, &witness,
			"version", "lane", "outerPlanSha256", "outcomeSha256", "orderEffects", "legs", "postings", "recipientHeads", "recipientTails", "currentRecipientProofVersion",
			"currentRecipientProofBytes", "currentRecipientProofSha256", "currentRecipientSignerRef", "currentRecipientSignerKeySha256", "currentRecipientSignature") ||
		len(witness.OrderEffects) < 1 || len(witness.OrderEffects) > 2 || len(witness.Legs) != len(i.Fills)*2 {
		return fail()
	}
	type cust = ownerModeRecoveryCustodyV3
	decodeCustody := func(raw []json.RawMessage) (map[string]cust, bool) {
		if raw == nil || len(raw) > 4096 {
			return nil, false
		}
		out := make(map[string]cust, len(raw))
		for _, row := range raw {
			var c cust
			if !ownerModeReadObjectV3(row, &c, "ownerId", "custodyRef", "version", "custodySha256") ||
				!ownerModeIDsV3(c.OwnerID, c.CustodyRef) || c.Version <= 0 || !ownerModeDigestsV3(c.CustodySHA256) {
				return nil, false
			}
			if _, exists := out[c.OwnerID]; exists {
				return nil, false
			}
			out[c.OwnerID] = c
		}
		return out, true
	}
	start, ok := decodeCustody(before.Custody)
	if !ok {
		return fail()
	}
	finish, ok := decodeCustody(after.Custody)
	if !ok || len(start) != len(finish) {
		return fail()
	}
	affected := []string{}
	seen := map[string]bool{}
	apply := func(f OwnerFeeNativeLegProofV1, owner string) bool {
		previous, ok := start[owner]
		if !ok || f.Policy.OwnerID != owner || f.Before.CustodyVersion == math.MaxInt64 || f.After.CustodyVersion != f.Before.CustodyVersion+1 ||
			previous != (cust{owner, f.Policy.CustodyRef, f.Before.CustodyVersion, f.Before.CustodySHA256}) {
			return false
		}
		start[owner] = cust{owner, f.Policy.CustodyRef, f.After.CustodyVersion, f.After.CustodySHA256}
		if !seen[owner] {
			affected = append(affected, owner)
			seen[owner] = true
		}
		return true
	}
	order, f, ok := feeRecoveryFactV5(witness.OrderEffects[0], true)
	if !ok || order.Kind != "reserve" || !apply(f, i.Intent.OwnerID) {
		return fail()
	}
	for n, fill := range i.Fills {
		_, maker, mk := feeRecoveryFactV5(witness.Legs[n*2], false)
		_, taker, tk := feeRecoveryFactV5(witness.Legs[n*2+1], false)
		if !mk || !tk || !apply(maker, fill.MakerOwnerID) || !apply(taker, i.Intent.OwnerID) {
			return fail()
		}
	}
	if len(witness.OrderEffects) == 2 {
		x, f, ok := feeRecoveryFactV5(witness.OrderEffects[1], true)
		if !ok || x.Kind != "cancel" || !apply(f, i.Intent.OwnerID) {
			return fail()
		}
	}
	for owner, c := range start {
		if finish[owner] != c {
			return fail()
		}
	}
	decodeRecipients := func(raw []json.RawMessage) (map[string]OwnerFeeRecipientHeadV1, bool) {
		if raw == nil || len(raw) > 4096 {
			return nil, false
		}
		out := make(map[string]OwnerFeeRecipientHeadV1, len(raw))
		for _, row := range raw {
			var x ownerFeeImageRecipientV5
			if !ownerModeReadObjectV3(row, &x, "symbol", "recipientId", "custodyRef", "approvalRef", "approvalSha256", "creditedRaw", "version", "custodySha256") ||
				!ownerModeStockV3(x.Symbol) || !feeHeadValidV1(x.head()) {
				return nil, false
			}
			k := x.Symbol + "\x00" + x.RecipientID
			if _, exists := out[k]; exists {
				return nil, false
			}
			out[k] = x.head()
		}
		return out, true
	}
	preRecipients, ok := decodeRecipients(before.FeeRecipients)
	if !ok {
		return fail()
	}
	postRecipients, ok := decodeRecipients(after.FeeRecipients)
	if !ok || len(preRecipients) != len(postRecipients) {
		return fail()
	}
	heads, ok := feeRecoveryHeadsV5(witness.RecipientHeads)
	if !ok {
		return fail()
	}
	tails, ok := feeRecoveryHeadsV5(witness.RecipientTails)
	if !ok || len(heads) != len(tails) {
		return fail()
	}
	for n, h := range heads {
		k := i.Intent.Symbol + "\x00" + h.Recipient.RecipientID
		if preRecipients[k] != h || tails[n].Recipient.RecipientID != h.Recipient.RecipientID {
			return fail()
		}
		preRecipients[k] = tails[n]
	}
	for id, h := range preRecipients {
		if postRecipients[id] != h {
			return fail()
		}
	}
	return affected, true
}
