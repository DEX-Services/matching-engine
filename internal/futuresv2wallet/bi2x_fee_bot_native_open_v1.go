package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"regexp"
	"strconv"
	"strings"
)

const (
	BI2XFeeBotNativeOriginalReadRoleV1 = "bitdx_futures_bi2x_fee_bot_original_reader"
	BI2XFeeBotRootKindV1               = "BI2X_V8_BOT_ROOT_ADMISSION"
	BI2XFeeBotGrantKindV1              = "BI2X_V8_BOT_OPEN_GRANT"
	BI2XFeeBotWindowKindV1             = "BI2X_V8_BOT_REGISTRY_WINDOW"
	BI2XFeeBotRootDomainV1             = "BITDX_FUTURES_BI2X_V8_BOT_ROOT_V1\n"
	BI2XFeeBotGrantDomainV1            = "BITDX_FUTURES_BI2X_V8_BOT_OPEN_GRANT_V1\n"
	BI2XFeeBotWindowDomainV1           = "BITDX_FUTURES_BI2X_V8_BOT_REGISTRY_WINDOW_V1\n"
	bi2xFeeBotDurableDomainV1          = "BITDX_FUTURES_BI2X_V8_BOT_DURABLE_ROOT_V1\n"
	bi2xFeeBotMaxDocumentV1            = 8192
	maxBI2XFeeBotUnixV1                = 999999999999
)

var bi2xFeeBotRoleV1 = regexp.MustCompile(`^bitdx_futures_bi2x_[a-z0-9_]*bot[a-z0-9_]*$`)

// BI2XFeeBotRootV1 is distinct from stock V3 or stock fee V5 enrollment.
// FeeScopeApproval binds the actual V8 scope enrollment, not the per-plan approval.
type BI2XFeeBotRootV1 struct {
	Version                 int    `json:"version"`
	Kind                    string `json:"kind"`
	Lane                    string `json:"lane"`
	CustodyLane             string `json:"custodyLane"`
	RootRef                 string `json:"rootRef"`
	DurableRootSHA256       string `json:"durableRootSha256"`
	BotID                   string `json:"botId"`
	OwnerID                 string `json:"ownerId"`
	BotSpecSHA256           string `json:"botSpecSha256"`
	Strategy                string `json:"strategy"`
	ReleaseRef              string `json:"releaseRef"`
	ReleaseEpoch            int64  `json:"releaseEpoch"`
	Symbol                  string `json:"symbol"`
	FeeScopeApprovalRef     string `json:"feeScopeApprovalRef"`
	FeeScopeApprovalSHA256  string `json:"feeScopeApprovalSha256"`
	CustodyRef              string `json:"custodyRef"`
	FundingEvidenceRef      string `json:"fundingEvidenceRef"`
	NativeActorRole         string `json:"nativeActorRole"`
	SignerRef               string `json:"signerRef"`
	SignerKeySHA256         string `json:"signerKeySha256"`
	GrantIssuerRef          string `json:"grantIssuerRef"`
	GrantIssuerKeySHA256    string `json:"grantIssuerKeySha256"`
	InceptionEvidenceSHA256 string `json:"inceptionEvidenceSha256"`
	MaxOpenQtyRaw           int64  `json:"maxOpenQtyRaw"`
	RegistryIssuerRef       string `json:"registryIssuerRef"`
	RegistryIssuerKeySHA256 string `json:"registryIssuerKeySha256"`
	IssuedUnix              int64  `json:"issuedUnix"`
	ExpiresUnix             int64  `json:"expiresUnix"`
}

type BI2XFeeBotOpenGrantV1 struct {
	Version                         int    `json:"version"`
	Kind                            string `json:"kind"`
	Lane                            string `json:"lane"`
	CustodyLane                     string `json:"custodyLane"`
	RootRef                         string `json:"rootRef"`
	RootSHA256                      string `json:"rootSha256"`
	DurableRootSHA256               string `json:"durableRootSha256"`
	BotID                           string `json:"botId"`
	OwnerID                         string `json:"ownerId"`
	BotSpecSHA256                   string `json:"botSpecSha256"`
	Strategy                        string `json:"strategy"`
	GrantRef                        string `json:"grantRef"`
	Nonce                           string `json:"nonce"`
	IssuerRef                       string `json:"issuerRef"`
	IssuerKeySHA256                 string `json:"issuerKeySha256"`
	ChildPlanSHA256                 string `json:"childPlanSha256"`
	Slot                            int64  `json:"slot"`
	DurableChildClaimSHA256         string `json:"durableChildClaimSha256"`
	WorkerID                        string `json:"workerId"`
	WorkerGeneration                int64  `json:"workerGeneration"`
	WorkerLeaseSHA256               string `json:"workerLeaseSha256"`
	ReleaseRef                      string `json:"releaseRef"`
	ReleaseEpoch                    int64  `json:"releaseEpoch"`
	Symbol                          string `json:"symbol"`
	WriterID                        string `json:"writerId"`
	WriterGeneration                int64  `json:"writerGeneration"`
	LeaseSHA256                     string `json:"leaseSha256"`
	PlanRef                         string `json:"planRef"`
	OuterPlanSHA256                 string `json:"outerPlanSha256"`
	InnerPlanSHA256                 string `json:"innerPlanSha256"`
	NativeProofSHA256               string `json:"nativeProofSha256"`
	CheckpointRef                   string `json:"checkpointRef"`
	CheckpointManifestSHA256        string `json:"checkpointManifestSha256"`
	SourceSequence                  int64  `json:"sourceSequence"`
	BookSequence                    int64  `json:"bookSequence"`
	SourceSHA256                    string `json:"sourceSha256"`
	BookSHA256                      string `json:"bookSha256"`
	MarkSHA256                      string `json:"markSha256"`
	ReaderLeaseSHA256               string `json:"readerLeaseSha256"`
	CurrentRecipientSHA256          string `json:"currentRecipientSha256"`
	ClientID                        string `json:"clientId"`
	OrderID                         string `json:"orderId"`
	CustodyRef                      string `json:"custodyRef"`
	CustodyVersion                  int64  `json:"custodyVersion"`
	CustodySHA256                   string `json:"custodySha256"`
	RegistryWindowRef               string `json:"registryWindowRef"`
	RegistryWindowSHA256            string `json:"registryWindowSha256"`
	RegistryWindowSignatureSHA256   string `json:"registryWindowSignatureSha256"`
	CycleBindingSHA256              string `json:"cycleBindingSha256"`
	ChildEvidenceSHA256             string `json:"childEvidenceSha256"`
	ChildRegisteredUnix             int64  `json:"childRegisteredUnix"`
	WorkerEvidenceSHA256            string `json:"workerEvidenceSha256"`
	WorkerRegisteredUnix            int64  `json:"workerRegisteredUnix"`
	CheckpointSignatureSHA256       string `json:"checkpointSignatureSha256"`
	MarkSignatureSHA256             string `json:"markSignatureSha256"`
	CurrentRecipientSignatureSHA256 string `json:"currentRecipientSignatureSha256"`
	RequestedQtyRaw                 int64  `json:"requestedQtyRaw"`
	IssuedUnix                      int64  `json:"issuedUnix"`
	ExpiresUnix                     int64  `json:"expiresUnix"`
}

// BI2XFeeBotRegistryWindowV1 is the current, independently signed active
// worker/child window for exactly this candidate. A digest of caller-provided
// rows is not a registry window. The issuer is pinned independently.
type BI2XFeeBotRegistryWindowV1 struct {
	Version                  int    `json:"version"`
	Kind                     string `json:"kind"`
	Lane                     string `json:"lane"`
	CustodyLane              string `json:"custodyLane"`
	WindowRef                string `json:"windowRef"`
	IssuerRef                string `json:"issuerRef"`
	IssuerKeySHA256          string `json:"issuerKeySha256"`
	ReaderApprovalRef        string `json:"readerApprovalRef"`
	SnapshotSHA256           string `json:"snapshotSha256"`
	ReadProofSHA256          string `json:"readProofSha256"`
	RootRef                  string `json:"rootRef"`
	RootSHA256               string `json:"rootSha256"`
	DurableRootSHA256        string `json:"durableRootSha256"`
	GrantRef                 string `json:"grantRef"`
	Nonce                    string `json:"nonce"`
	Slot                     int64  `json:"slot"`
	ChildPlanSHA256          string `json:"childPlanSha256"`
	DurableChildClaimSHA256  string `json:"durableChildClaimSha256"`
	CycleBindingSHA256       string `json:"cycleBindingSha256"`
	ChildEvidenceSHA256      string `json:"childEvidenceSha256"`
	ChildRegisteredUnix      int64  `json:"childRegisteredUnix"`
	WorkerID                 string `json:"workerId"`
	WorkerGeneration         int64  `json:"workerGeneration"`
	WorkerLeaseSHA256        string `json:"workerLeaseSha256"`
	WorkerEvidenceSHA256     string `json:"workerEvidenceSha256"`
	WorkerRegisteredUnix     int64  `json:"workerRegisteredUnix"`
	ReleaseRef               string `json:"releaseRef"`
	ReleaseEpoch             int64  `json:"releaseEpoch"`
	Symbol                   string `json:"symbol"`
	WriterID                 string `json:"writerId"`
	WriterGeneration         int64  `json:"writerGeneration"`
	LeaseSHA256              string `json:"leaseSha256"`
	CheckpointRef            string `json:"checkpointRef"`
	CheckpointManifestSHA256 string `json:"checkpointManifestSha256"`
	SourceSequence           int64  `json:"sourceSequence"`
	BookSequence             int64  `json:"bookSequence"`
	SourceSHA256             string `json:"sourceSha256"`
	BookSHA256               string `json:"bookSha256"`
	PlanRef                  string `json:"planRef"`
	OuterPlanSHA256          string `json:"outerPlanSha256"`
	OrderID                  string `json:"orderId"`
	ObservedUnix             int64  `json:"observedUnix"`
	ExpiresUnix              int64  `json:"expiresUnix"`
}

// This configuration is obtained independently of a request. The durable
// enrollment, candidate grant and current registry window are separately
// selected, not accepted merely because a request supplied a public key.
type BI2XFeeBotOpenPinsV1 struct {
	Native                                                             BI2XFeeNativePinsV8
	RootSigner, GrantIssuer, RegistryIssuer                            OwnerFeeSignerPinV1
	NativeActorRole, FeeScopeApprovalRef, FeeScopeApprovalSHA256       string
	RootRef, RootSHA256, GrantRef, GrantSHA256                         string
	RegistryWindowRef, RegistryWindowSHA256, RegistryReaderApprovalRef string
	ApprovedUntilUnix                                                  int64
}

type BI2XFeeBotOpenProofV1 struct {
	Native                            BI2XFeeNativeProofV8
	Root, RootSignature               []byte
	Grant, GrantSignature             []byte
	RegistryWindow, RegistrySignature []byte
}

// This is an opaque candidate, not proof of wallet mutation or admission.
type BI2XFeeBotVerifiedOpenV1 struct {
	originals BI2XFeeBotOpenOriginalsV1
}

type BI2XFeeBotOpenOriginalsV1 struct {
	Outer, NativeProof                []byte
	Root, RootSignature               []byte
	Grant, GrantSignature             []byte
	RegistryWindow, RegistrySignature []byte
}

func (v BI2XFeeBotVerifiedOpenV1) Originals() BI2XFeeBotOpenOriginalsV1 {
	x := v.originals
	return BI2XFeeBotOpenOriginalsV1{
		bytes.Clone(x.Outer), bytes.Clone(x.NativeProof), bytes.Clone(x.Root), bytes.Clone(x.RootSignature),
		bytes.Clone(x.Grant), bytes.Clone(x.GrantSignature), bytes.Clone(x.RegistryWindow), bytes.Clone(x.RegistrySignature),
	}
}

// BI2XFeeBotDurableRootDigestV1 derives only the durable identity, not its
// authorization. Exact canonical IDs make the line encoding unambiguous.
func BI2XFeeBotDurableRootDigestV1(bot, owner, symbol, spec, release string, epoch int64) (string, error) {
	if !ownerModeIDsV3(bot, owner, release) || !ownerModeValidDigestV3(spec) || symbol != bi2xAtomicSymbol || epoch <= 0 {
		return "", ErrOwnerModeInvalidV3
	}
	parts := []string{bot, owner, symbol, spec, release, strconv.FormatInt(epoch, 10), BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1}
	return ownerModeDigestV3([]byte(bi2xFeeBotDurableDomainV1 + strings.Join(parts, "\n"))), nil
}

func bi2xFeeBotWindowTimesV1(issue, expiry, now int64) bool {
	return issue > 0 && issue <= now && now < expiry && expiry <= maxBI2XFeeBotUnixV1
}

func bi2xFeeBotDocumentV1(version int, kind, lane, custody, expected string) bool {
	return version == 1 && kind == expected && lane == BI2XFeeLaneV1 && custody == BI2XAtomicCustodyLaneV1
}

func bi2xFeeBotOwnDocumentV1(raw, sig []byte) ([]byte, []byte, bool) {
	if len(raw) == 0 || len(raw) > bi2xFeeBotMaxDocumentV1 || len(sig) != ed25519.SignatureSize {
		return nil, nil, false
	}
	return bytes.Clone(raw), bytes.Clone(sig), true
}

func bi2xFeeBotIndependentV1(native bi2xFeeNativeTranscriptV8, pins BI2XFeeNativePinsV8, writer string, roles ...OwnerFeeSignerPinV1) bool {
	if native.Mark == nil || native.Recipient == nil {
		return false
	}
	seenRefs := map[string]bool{writer: true, pins.ReaderIssuer.Ref: true}
	seenKeys := map[string]bool{native.Mark.ReaderIssuerKeySHA256: true}
	for _, x := range []bi2xFeeNativeSignerTranscriptV8{native.Owner, native.Policy, native.Checkpoint.bi2xFeeNativeSignerTranscriptV8, native.Mark.bi2xFeeNativeSignerTranscriptV8, native.Recipient.bi2xFeeNativeSignerTranscriptV8} {
		seenRefs[x.SignerRef], seenKeys[x.KeySHA256] = true, true
	}
	for _, x := range native.Consents {
		seenRefs[x.SignerRef], seenKeys[x.KeySHA256] = true, true
	}
	for _, x := range roles {
		k := ownerModeDigestV3(x.Key)
		if seenRefs[x.Ref] || seenKeys[k] {
			return false
		}
		seenRefs[x.Ref], seenKeys[k] = true, true
	}
	return true
}

func bi2xFeeBotWindowBindsGrantV1(w BI2XFeeBotRegistryWindowV1, g BI2XFeeBotOpenGrantV1) bool {
	return w.WindowRef == g.RegistryWindowRef && w.RootRef == g.RootRef && w.RootSHA256 == g.RootSHA256 && w.DurableRootSHA256 == g.DurableRootSHA256 &&
		w.GrantRef == g.GrantRef && w.Nonce == g.Nonce && w.Slot == g.Slot && w.ChildPlanSHA256 == g.ChildPlanSHA256 && w.DurableChildClaimSHA256 == g.DurableChildClaimSHA256 &&
		w.CycleBindingSHA256 == g.CycleBindingSHA256 && w.ChildEvidenceSHA256 == g.ChildEvidenceSHA256 && w.ChildRegisteredUnix == g.ChildRegisteredUnix &&
		w.WorkerID == g.WorkerID && w.WorkerGeneration == g.WorkerGeneration && w.WorkerLeaseSHA256 == g.WorkerLeaseSHA256 && w.WorkerEvidenceSHA256 == g.WorkerEvidenceSHA256 && w.WorkerRegisteredUnix == g.WorkerRegisteredUnix &&
		w.ReleaseRef == g.ReleaseRef && w.ReleaseEpoch == g.ReleaseEpoch && w.Symbol == g.Symbol && w.WriterID == g.WriterID && w.WriterGeneration == g.WriterGeneration && w.LeaseSHA256 == g.LeaseSHA256 &&
		w.CheckpointRef == g.CheckpointRef && w.CheckpointManifestSHA256 == g.CheckpointManifestSHA256 && w.SourceSequence == g.SourceSequence && w.BookSequence == g.BookSequence &&
		w.SourceSHA256 == g.SourceSHA256 && w.BookSHA256 == g.BookSHA256 && w.PlanRef == g.PlanRef && w.OuterPlanSHA256 == g.OuterPlanSHA256 && w.OrderID == g.OrderID
}

// VerifyBI2XFeeBotNativeOpenV1 authenticates the exact bounded DCA/TWAP
// BI2X market IOC opening candidate. It keeps the original V8 owner/maker
// proof and independent BOT evidence separate. It does not issue any
// proof, enroll a root or worker, execute SQL, or publish an outcome.
func VerifyBI2XFeeBotNativeOpenV1(outer []byte, proof BI2XFeeBotOpenProofV1, pins BI2XFeeBotOpenPinsV1, leaseSHA string, nowMS int64) (BI2XFeeBotVerifiedOpenV1, error) {
	fail := func() (BI2XFeeBotVerifiedOpenV1, error) { return BI2XFeeBotVerifiedOpenV1{}, ErrOwnerModeInvalidV3 }
	now := nowMS / 1000
	if !bi2xMillisV1(nowMS) || now >= pins.ApprovedUntilUnix || pins.ApprovedUntilUnix > maxBI2XFeeBotUnixV1 ||
		len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 || len(pins.NativeActorRole) > 63 || !bi2xFeeBotRoleV1.MatchString(pins.NativeActorRole) || pins.NativeActorRole == BI2XFeeBotNativeOriginalReadRoleV1 ||
		!ownerModeIDsV3(pins.FeeScopeApprovalRef, pins.RootRef, pins.GrantRef, pins.RegistryWindowRef, pins.RegistryReaderApprovalRef) ||
		!ownerModeDigestsV3(pins.FeeScopeApprovalSHA256, pins.RootSHA256, pins.GrantSHA256, pins.RegistryWindowSHA256, leaseSHA) {
		return fail()
	}
	outer = bytes.Clone(outer)
	root, rootSig, rok := bi2xFeeBotOwnDocumentV1(proof.Root, proof.RootSignature)
	grant, grantSig, gok := bi2xFeeBotOwnDocumentV1(proof.Grant, proof.GrantSignature)
	registry, registrySig, wok := bi2xFeeBotOwnDocumentV1(proof.RegistryWindow, proof.RegistrySignature)
	rootPin, rpk := ownBI2XFeeSignerV1(pins.RootSigner)
	grantPin, gpk := ownBI2XFeeSignerV1(pins.GrantIssuer)
	registryPin, wpk := ownBI2XFeeSignerV1(pins.RegistryIssuer)
	if !rok || !gok || !wok || !rpk || !gpk || !wpk ||
		pins.RootSHA256 != ownerModeDigestV3(root) || pins.GrantSHA256 != ownerModeDigestV3(grant) || pins.RegistryWindowSHA256 != ownerModeDigestV3(registry) {
		return fail()
	}
	var r BI2XFeeBotRootV1
	var g BI2XFeeBotOpenGrantV1
	var w BI2XFeeBotRegistryWindowV1
	if !ownerModeDecodeV3(root, &r, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(grant, &g, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(registry, &w, bi2xFeeBotMaxDocumentV1) ||
		!bi2xFeeBotDocumentV1(r.Version, r.Kind, r.Lane, r.CustodyLane, BI2XFeeBotRootKindV1) ||
		!bi2xFeeBotDocumentV1(g.Version, g.Kind, g.Lane, g.CustodyLane, BI2XFeeBotGrantKindV1) ||
		!bi2xFeeBotDocumentV1(w.Version, w.Kind, w.Lane, w.CustodyLane, BI2XFeeBotWindowKindV1) ||
		!feeVerifyV1(rootPin, BI2XFeeBotRootDomainV1, root, rootSig) || !feeVerifyV1(grantPin, BI2XFeeBotGrantDomainV1, grant, grantSig) || !feeVerifyV1(registryPin, BI2XFeeBotWindowDomainV1, registry, registrySig) {
		return fail()
	}
	durable, err := BI2XFeeBotDurableRootDigestV1(r.BotID, r.OwnerID, r.Symbol, r.BotSpecSHA256, r.ReleaseRef, r.ReleaseEpoch)
	if err != nil || r.DurableRootSHA256 != durable || r.RootRef != pins.RootRef || r.NativeActorRole != pins.NativeActorRole ||
		r.FeeScopeApprovalRef != pins.FeeScopeApprovalRef || r.FeeScopeApprovalSHA256 != pins.FeeScopeApprovalSHA256 ||
		r.SignerRef != rootPin.Ref || r.SignerKeySHA256 != ownerModeDigestV3(rootPin.Key) ||
		r.GrantIssuerRef != grantPin.Ref || r.GrantIssuerKeySHA256 != ownerModeDigestV3(grantPin.Key) ||
		r.RegistryIssuerRef != registryPin.Ref || r.RegistryIssuerKeySHA256 != ownerModeDigestV3(registryPin.Key) ||
		(r.Strategy != "futures_dca" && r.Strategy != "futures_twap") || !ownerModeIDsV3(r.CustodyRef, r.FundingEvidenceRef) ||
		!ownerModeValidDigestV3(r.InceptionEvidenceSHA256) || r.MaxOpenQtyRaw <= 0 || !bi2xFeeBotWindowTimesV1(r.IssuedUnix, r.ExpiresUnix, now) ||
		g.RootRef != r.RootRef || g.RootSHA256 != pins.RootSHA256 || g.DurableRootSHA256 != durable ||
		g.BotID != r.BotID || g.OwnerID != r.OwnerID || g.BotSpecSHA256 != r.BotSpecSHA256 || g.Strategy != r.Strategy || g.ReleaseRef != r.ReleaseRef ||
		g.ReleaseEpoch != r.ReleaseEpoch || g.Symbol != r.Symbol || g.CustodyRef != r.CustodyRef || g.GrantRef != pins.GrantRef ||
		g.IssuerRef != grantPin.Ref || g.IssuerKeySHA256 != r.GrantIssuerKeySHA256 || !ownerModeIDsV3(g.Nonce, g.WorkerID) ||
		g.Slot < 0 || g.Slot > 2147483647 || g.WorkerGeneration <= 0 || g.WorkerLeaseSHA256 == g.LeaseSHA256 || g.RequestedQtyRaw <= 0 || g.RequestedQtyRaw > r.MaxOpenQtyRaw ||
		!ownerModeDigestsV3(g.ChildPlanSHA256, g.DurableChildClaimSHA256, g.WorkerLeaseSHA256, g.CycleBindingSHA256, g.ChildEvidenceSHA256, g.WorkerEvidenceSHA256) ||
		g.RegistryWindowRef != pins.RegistryWindowRef || g.RegistryWindowSHA256 != pins.RegistryWindowSHA256 ||
		g.RegistryWindowSignatureSHA256 != ownerModeDigestV3(registrySig) ||
		w.IssuerRef != registryPin.Ref || w.IssuerKeySHA256 != r.RegistryIssuerKeySHA256 || w.ReaderApprovalRef != pins.RegistryReaderApprovalRef ||
		!ownerModeDigestsV3(w.SnapshotSHA256, w.ReadProofSHA256) || !bi2xFeeBotWindowBindsGrantV1(w, g) ||
		!bi2xFeeBotWindowTimesV1(w.ObservedUnix, w.ExpiresUnix, now) || !bi2xFeeBotWindowTimesV1(g.IssuedUnix, g.ExpiresUnix, now) ||
		g.ChildRegisteredUnix < r.IssuedUnix || g.WorkerRegisteredUnix < r.IssuedUnix ||
		g.ChildRegisteredUnix > w.ObservedUnix || g.WorkerRegisteredUnix > w.ObservedUnix || w.ObservedUnix > g.IssuedUnix ||
		g.ExpiresUnix > w.ExpiresUnix || w.ExpiresUnix > r.ExpiresUnix || w.ExpiresUnix > pins.ApprovedUntilUnix {
		return fail()
	}
	o, err := DecodeBI2XFeeOpeningPlanV1(outer)
	if err != nil {
		return fail()
	}
	inner, err := DecodeBI2XAtomicPlanV1(o.InnerPlan)
	if err != nil {
		return fail()
	}
	p, i := inner.Plan, inner.Plan.Intent
	if i.MarginMode != "ISOLATED" || i.OrderType != "MARKET" || i.TimeInForce != "IOC" || i.ReduceOnly || i.PostOnly ||
		i.LotID != "" || i.LotVersion != 0 || i.LotSide != "" || i.LotQtyRaw != 0 ||
		i.OwnerID != g.OwnerID || i.ReleaseRef != g.ReleaseRef || i.ReleaseEpoch != g.ReleaseEpoch || i.Symbol != g.Symbol ||
		i.QtyRaw != g.RequestedQtyRaw || i.ClientID != g.ClientID || i.OrderID != g.OrderID ||
		i.CustodyRef != g.CustodyRef || i.CustodyVersion != g.CustodyVersion || i.CustodySHA256 != g.CustodySHA256 ||
		p.WriterID != g.WriterID || p.WriterGeneration != g.WriterGeneration || g.LeaseSHA256 != leaseSHA ||
		p.PlanRef != g.PlanRef || g.OuterPlanSHA256 != ownerModeDigestV3(outer) || g.InnerPlanSHA256 != o.InnerPlanSHA256 ||
		p.CheckpointRef != g.CheckpointRef || p.CheckpointSequence != g.SourceSequence || p.BookSequence != g.BookSequence ||
		p.SourceHeadSHA256 != g.SourceSHA256 || p.BookHeadSHA256 != g.BookSHA256 ||
		w.ObservedUnix < p.ObservedUnix || w.ExpiresUnix > p.ExpiresUnix {
		return fail()
	}

	// Read horizons from the exact owned originals passed to the native
	// verifier, not from the candidate or a second caller-supplied projection.
	if len(proof.Native.CheckpointBytes) == 0 || len(proof.Native.CheckpointBytes) > 8192 ||
		len(proof.Native.RecipientBytes) == 0 || len(proof.Native.RecipientBytes) > ownerFeeCurrentRecipientMaxV1 {
		return fail()
	}
	proof.Native.CheckpointBytes = bytes.Clone(proof.Native.CheckpointBytes)
	proof.Native.RecipientBytes = bytes.Clone(proof.Native.RecipientBytes)
	native, err := VerifyBI2XFeeNativeProofV8(outer, proof.Native, pins.Native, leaseSHA, "OPEN", nowMS)
	var n bi2xFeeNativeTranscriptV8
	var checkpoint BI2XFeeCheckpointV8
	var recipient BI2XFeeCurrentRecipientProofV1
	if err != nil || !ownerModeDecodeV3(native, &n, 131072) || !bi2xFeeBotIndependentV1(n, pins.Native, p.WriterID, rootPin, grantPin, registryPin) ||
		!ownerModeDecodeV3(proof.Native.CheckpointBytes, &checkpoint, 8192) || !ownerModeDecodeV3(proof.Native.RecipientBytes, &recipient, ownerFeeCurrentRecipientMaxV1) ||
		w.ExpiresUnix > checkpoint.ExpiresUnix || w.ExpiresUnix > recipient.ExpiresUnix || w.ExpiresUnix > inner.Mark.ExpiresMillis/1000 ||
		g.NativeProofSHA256 != ownerModeDigestV3(native) || n.Checkpoint.ManifestSHA256 != g.CheckpointManifestSHA256 || n.Checkpoint.SignatureSHA256 != g.CheckpointSignatureSHA256 ||
		n.Mark.MessageSHA256 != g.MarkSHA256 || n.Mark.SignatureSHA256 != g.MarkSignatureSHA256 || n.Mark.ReaderLeaseSHA256 != g.ReaderLeaseSHA256 ||
		n.Recipient.ManifestSHA256 != g.CurrentRecipientSHA256 || n.Recipient.SignatureSHA256 != g.CurrentRecipientSignatureSHA256 {
		return fail()
	}
	return BI2XFeeBotVerifiedOpenV1{BI2XFeeBotOpenOriginalsV1{outer, native, root, rootSig, grant, grantSig, registry, registrySig}}, nil
}
