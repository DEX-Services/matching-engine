package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Exact C11 canonical signed replay and root/claim grammar from Bots
// 86bddabe826870fbf74dd320fc631f1f5f6443e5. This local counterpart omits
// append/transport or writer authorization and consumes only original evidence.
const (
	BI2XRegistryLaneV1             = "BI2X_FEE_V1"
	BI2XRegistryCustodyV1          = "BI2X_ONLY"
	BI2XRegistrySymbolV1           = "BI2X-BI2XUSD"
	BI2XRegistryRootDomainV1       = "BITDX_FUTURES_BI2X_V8_BOT_ROOT_V1\n"
	BI2XRegistryInceptionDomainV1  = "BITDX_FUTURES_BI2X_V8_BOT_ROOT_INCEPTION_V1\n"
	BI2XRegistryWorkerDomainV1     = "BITDX_FUTURES_BI2X_V8_BOT_PHYSICAL_WORKER_V1\n"
	BI2XRegistryChildDomainV1      = "BITDX_FUTURES_BI2X_V8_BOT_CHILD_V1\n"
	BI2XRegistryClaimDomainV1      = "BITDX_FUTURES_BI2X_V8_BOT_DURABLE_CHILD_CLAIM_V1\n"
	BI2XRegistryReadDomainV1       = "BITDX_FUTURES_BI2X_V8_BOT_REGISTRY_READ_V1\n"
	BI2XRegistryCheckpointDomainV1 = "BITDX_FUTURES_BI2X_FEE_CHECKPOINT_V1\n"
	BI2XRegistryMaxRecordsV1       = 256
)

// This independently protected read-only role cannot be admitted as a
// BOT actor or root writer, even when a correctly signed root names it.
const bi2xRegistryOriginalReaderRoleV1 = "bitdx_futures_bi2x_fee_bot_original_reader"

var bi2xBotRegistryActorV1 = regexp.MustCompile(`^bitdx_futures_bi2x_[a-z0-9_]*bot[a-z0-9_]*$`)

// Exact canonical Backend V8 BOT root admission. Never re-encode an
// existing stock admission into this lane or generate its signature.
type BI2XRegistryRootAdmissionV1 struct {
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

type BI2XRegistryIdentityV1 struct {
	BotID             string `json:"botId"`
	OwnerID           string `json:"ownerId"`
	BotSpecSHA256     string `json:"botSpecSha256"`
	ReleaseRef        string `json:"releaseRef"`
	ReleaseEpoch      int64  `json:"releaseEpoch"`
	DurableRootSHA256 string `json:"durableRootSha256"`
}

func (r BI2XRegistryIdentityV1) Valid() bool {
	return bi2xC16IdentifierV1(r.BotID) && bi2xC16IdentifierV1(r.OwnerID) && bi2xC16DigestV1(r.BotSpecSHA256) && bi2xC16IdentifierV1(r.ReleaseRef) && r.ReleaseEpoch > 0 &&
		r.DurableRootSHA256 == ownerModeDigestV3([]byte("BITDX_FUTURES_BI2X_V8_BOT_DURABLE_ROOT_V1\n"+strings.Join([]string{r.BotID, r.OwnerID, BI2XRegistrySymbolV1, r.BotSpecSHA256, r.ReleaseRef, strconv.FormatInt(r.ReleaseEpoch, 10), BI2XRegistryLaneV1, BI2XRegistryCustodyV1}, "\n")))
}

type BI2XRegistryInceptionV1 struct {
	Version                int                    `json:"version"`
	Root                   BI2XRegistryIdentityV1 `json:"root"`
	SignerRef              string                 `json:"signerRef"`
	ApprovalRef            string                 `json:"approvalRef"`
	Nonce                  string                 `json:"nonce"`
	PriorInventorySHA256   string                 `json:"priorInventorySha256"`
	LegacyObligationSHA256 string                 `json:"legacyObligationSha256"`
	PredecessorFenceSHA256 string                 `json:"predecessorFenceSha256"`
	BirthReceiptSHA256     string                 `json:"birthReceiptSha256"`
	ObservedUnix           int64                  `json:"observedUnix"`
	ExpiresUnix            int64                  `json:"expiresUnix"`
}

type BI2XRegistryWorkerV1 struct {
	Version                   int                    `json:"version"`
	Root                      BI2XRegistryIdentityV1 `json:"root"`
	RootSHA256                string                 `json:"rootSha256"`
	InceptionEvidenceSHA256   string                 `json:"inceptionEvidenceSha256"`
	SignerRef                 string                 `json:"signerRef"`
	ApprovalRef               string                 `json:"approvalRef"`
	Nonce                     string                 `json:"nonce"`
	WorkerID                  string                 `json:"workerId"`
	WorkerGeneration          int64                  `json:"workerGeneration"`
	WorkerLeaseSHA256         string                 `json:"workerLeaseSha256"`
	WriterID                  string                 `json:"writerId"`
	WriterGeneration          int64                  `json:"writerGeneration"`
	WriterLeaseSHA256         string                 `json:"writerLeaseSha256"`
	WorkerClaimEvidenceSHA256 string                 `json:"workerClaimEvidenceSha256"`
	Sequence                  int64                  `json:"sequence"`
	PreviousEvidenceSHA256    string                 `json:"previousEvidenceSha256"`
	State                     string                 `json:"state"`
	ProcessIdentitySHA256     string                 `json:"processIdentitySha256"`
	BirthObservationSHA256    string                 `json:"birthObservationSha256"`
	PhysicalObservationSHA256 string                 `json:"physicalObservationSha256"`
	ObservedUnix              int64                  `json:"observedUnix"`
	ExpiresUnix               int64                  `json:"expiresUnix"`
}

// The separately signed child document is the durable plan for the first
// DCA/TWAP MARKET IOC slot. No unsupported strategy or second economic
// child is admitted until native original-result recovery exists.
type BI2XRegistryChildV1 struct {
	Version              int                    `json:"version"`
	Root                 BI2XRegistryIdentityV1 `json:"root"`
	RootSHA256           string                 `json:"rootSha256"`
	SignerRef            string                 `json:"signerRef"`
	ApprovalRef          string                 `json:"approvalRef"`
	Nonce                string                 `json:"nonce"`
	Strategy             string                 `json:"strategy"`
	CycleBindingSHA256   string                 `json:"cycleBindingSha256"`
	ChildPlanSHA256      string                 `json:"childPlanSha256"`
	WorkerEvidenceSHA256 string                 `json:"workerEvidenceSha256"`
	WorkerID             string                 `json:"workerId"`
	WorkerGeneration     int64                  `json:"workerGeneration"`
	WorkerLeaseSHA256    string                 `json:"workerLeaseSha256"`
	ClientID             string                 `json:"clientId"`
	OrderID              string                 `json:"orderId"`
	QtyRaw               int64                  `json:"qtyRaw"`
	Side                 string                 `json:"side"`
	MarginMode           string                 `json:"marginMode"`
	OrderType            string                 `json:"orderType"`
	TimeInForce          string                 `json:"timeInForce"`
	PostOnly             bool                   `json:"postOnly"`
	ReduceOnly           bool                   `json:"reduceOnly"`
	ObservedUnix         int64                  `json:"observedUnix"`
	ExpiresUnix          int64                  `json:"expiresUnix"`
}

// Distinct deterministic child and client identifiers. This commits the
// actual first-slot plan, worker/strategy, side and quantity; no stock-plan
// ID and no caller-selected retry identity.
func BI2XRegistryChildPlanDigestV1(x BI2XRegistryChildV1) string {
	return bi2xC16TypedDigestV1([]any{"bitdx-futures-bi2x-v8-bot-child-plan-v1", x.Root, x.RootSHA256, x.Strategy, x.CycleBindingSHA256, x.WorkerEvidenceSHA256, x.WorkerID, x.WorkerGeneration, x.WorkerLeaseSHA256, x.QtyRaw, x.Side, x.MarginMode, x.OrderType, x.TimeInForce, x.PostOnly, x.ReduceOnly})
}
func BI2XRegistryClientIDV1(child string) string {
	return bi2xC16TypedDigestV1([]any{"bitdx-futures-bi2x-v8-bot-client-v1", child, 0})
}

// Exact V8 native checkpoint wire, distinct domain and lane. A claim's
// signed native plan hash is compared to the actual native packet by A.
type BI2XRegistryCheckpointV1 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	CustodyLane      string `json:"custodyLane"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}

type BI2XRegistryClaimV1 struct {
	Version                   int                    `json:"version"`
	Root                      BI2XRegistryIdentityV1 `json:"root"`
	RootSHA256                string                 `json:"rootSha256"`
	SignerRef                 string                 `json:"signerRef"`
	ApprovalRef               string                 `json:"approvalRef"`
	Nonce                     string                 `json:"nonce"`
	ExpectedRevision          int64                  `json:"expectedRevision"`
	ChildPlanSHA256           string                 `json:"childPlanSha256"`
	CycleBindingSHA256        string                 `json:"cycleBindingSha256"`
	ChildEvidenceSHA256       string                 `json:"childEvidenceSha256"`
	ChildRegisteredUnix       int64                  `json:"childRegisteredUnix"`
	WorkerEvidenceSHA256      string                 `json:"workerEvidenceSha256"`
	WorkerRegisteredUnix      int64                  `json:"workerRegisteredUnix"`
	WorkerID                  string                 `json:"workerId"`
	WorkerGeneration          int64                  `json:"workerGeneration"`
	WorkerLeaseSHA256         string                 `json:"workerLeaseSha256"`
	WriterID                  string                 `json:"writerId"`
	WriterGeneration          int64                  `json:"writerGeneration"`
	WriterLeaseSHA256         string                 `json:"writerLeaseSha256"`
	CheckpointManifestSHA256  string                 `json:"checkpointManifestSha256"`
	CheckpointSignatureSHA256 string                 `json:"checkpointSignatureSha256"`
	PlanRef                   string                 `json:"planRef"`
	OuterPlanSHA256           string                 `json:"outerPlanSha256"`
	Slot                      int64                  `json:"slot"`
	ClientID                  string                 `json:"clientId"`
	OrderID                   string                 `json:"orderId"`
	QtyRaw                    int64                  `json:"qtyRaw"`
	ObservedUnix              int64                  `json:"observedUnix"`
	ExpiresUnix               int64                  `json:"expiresUnix"`
}

// Four fixed immutable append records. Aux bytes are only inception for
// ROOT or native signed V8 checkpoint for CLAIM, never caller clock/key.
type BI2XRegistryRecordV1 struct {
	Kind           string `json:"kind"`
	Revision       int64  `json:"revision"`
	Raw            []byte `json:"raw"`
	Signature      []byte `json:"signature"`
	Aux            []byte `json:"aux"`
	AuxSignature   []byte `json:"auxSignature"`
	RegisteredUnix int64  `json:"registeredUnix"`
}

func (r BI2XRegistryRecordV1) EvidenceSHA256() string {
	return ownerModeDigestV3(append(bytes.Clone(r.Raw), r.Signature...))
}

type BI2XRegistryPinsV1 struct {
	Root                                                                                              BI2XRegistryIdentityV1
	RootSHA256, InceptionEvidenceSHA256, NativeActorRole, FeeScopeApprovalRef, FeeScopeApprovalSHA256 string
	PriorInventorySHA256, LegacyObligationSHA256, PredecessorFenceSHA256, BirthReceiptSHA256          string
	InceptionApprovalRef, PhysicalApprovalRef, ChildApprovalRef, ClaimApprovalRef, ReaderApprovalRef  string
	RootSigner, Inception, Physical, Child, Claim, Reader, Checkpoint, GrantIssuer, WindowIssuer      OwnerFeeSignerPinV1
	// Independently admitted V8 authority roster. Fixed native roles cannot be omitted.
	NativePolicy, NativeMark, NativeReaderIssuer, NativeRecipients, NativeMatch OwnerFeeSignerPinV1
	Owners, Clearing                                                            map[string]OwnerFeeSignerPinV1
	// Additional actual independent role pins only.
	OtherAuthorities                                                                    []OwnerFeeSignerPinV1
	WorkerID, WorkerLeaseSHA256, WorkerClaimEvidenceSHA256, WriterID, WriterLeaseSHA256 string
	WriterGeneration                                                                    int64
	CheckpointManifestSHA256, CheckpointSignatureSHA256                                 string
	ApprovedUntilUnix                                                                   int64
}
type bi2xC16RegistryVerifierV1 struct {
	p          BI2XRegistryPinsV1
	signerSPKI map[string]bool
}

func newBI2XC16RegistryVerifierV1(p BI2XRegistryPinsV1) (*bi2xC16RegistryVerifierV1, error) {
	if !p.Root.Valid() || !bi2xC16DigestV1(p.RootSHA256) || !bi2xC16DigestV1(p.InceptionEvidenceSHA256) || p.NativeActorRole == bi2xRegistryOriginalReaderRoleV1 || !bi2xBotRegistryActorV1.MatchString(p.NativeActorRole) || len(p.NativeActorRole) > 63 ||
		!bi2xC16DigestV1(p.FeeScopeApprovalSHA256) || !bi2xC16IdentifierV1(p.FeeScopeApprovalRef) || !bi2xC16DigestV1(p.PriorInventorySHA256) || !bi2xC16DigestV1(p.LegacyObligationSHA256) || !bi2xC16DigestV1(p.PredecessorFenceSHA256) || !bi2xC16DigestV1(p.BirthReceiptSHA256) ||
		!bi2xC16IdentifierV1(p.WorkerID) || !bi2xC16DigestV1(p.WorkerLeaseSHA256) || !bi2xC16DigestV1(p.WorkerClaimEvidenceSHA256) || !bi2xC16IdentifierV1(p.WriterID) || p.WriterGeneration < 1 || !bi2xC16DigestV1(p.WriterLeaseSHA256) || p.WorkerLeaseSHA256 == p.WriterLeaseSHA256 || p.WorkerID == p.WriterID || p.WorkerID == p.NativeActorRole || p.WriterID == p.NativeActorRole || !bi2xC16DigestV1(p.CheckpointManifestSHA256) || !bi2xC16DigestV1(p.CheckpointSignatureSHA256) ||
		p.ApprovedUntilUnix <= 0 || p.ApprovedUntilUnix > 999999999999 || len(p.OtherAuthorities) > 4096 || len(p.Owners) < 1 || len(p.Owners) > 4096 || len(p.Clearing) < 1 || len(p.Clearing) > 4096 {
		return nil, ErrOwnerModeInvalidV3
	}
	approvals := map[string]bool{}
	for _, s := range []string{p.FeeScopeApprovalRef, p.InceptionApprovalRef, p.PhysicalApprovalRef, p.ChildApprovalRef, p.ClaimApprovalRef, p.ReaderApprovalRef} {
		if !bi2xC16IdentifierV1(s) || approvals[s] {
			return nil, ErrOwnerModeInvalidV3
		}
		approvals[s] = true
	}
	if _, ok := p.Owners[p.Root.OwnerID]; !ok {
		return nil, ErrOwnerModeInvalidV3
	}
	p.OtherAuthorities = append([]OwnerFeeSignerPinV1(nil), p.OtherAuthorities...)
	roles := []*OwnerFeeSignerPinV1{&p.RootSigner, &p.Inception, &p.Physical, &p.Child, &p.Claim, &p.Reader, &p.Checkpoint, &p.GrantIssuer, &p.WindowIssuer, &p.NativePolicy, &p.NativeMark, &p.NativeReaderIssuer, &p.NativeRecipients, &p.NativeMatch}
	for i := range p.OtherAuthorities {
		roles = append(roles, &p.OtherAuthorities[i])
	}
	// Clone all configured authority maps and pins before use.
	owners, clearing := map[string]OwnerFeeSignerPinV1{}, map[string]OwnerFeeSignerPinV1{}
	for k, x := range p.Owners {
		if !bi2xC16IdentifierV1(k) {
			return nil, ErrOwnerModeInvalidV3
		}
		q := x
		roles = append(roles, &q)
		owners[k] = OwnerFeeSignerPinV1{Ref: x.Ref, Key: bytes.Clone(x.Key)}
	}
	for k, x := range p.Clearing {
		if !bi2xC16IdentifierV1(k) {
			return nil, ErrOwnerModeInvalidV3
		}
		q := x
		roles = append(roles, &q)
		clearing[k] = OwnerFeeSignerPinV1{Ref: x.Ref, Key: bytes.Clone(x.Key)}
	}
	p.Owners, p.Clearing = owners, clearing
	refs, keys := map[string]bool{p.WorkerID: true, p.WriterID: true, p.NativeActorRole: true}, map[string]bool{}
	signerSPKI := map[string]bool{}
	for _, r := range roles {
		if !bi2xC16IdentifierV1(r.Ref) || len(r.Key) != ed25519.PublicKeySize || bytes.Equal(r.Key, make([]byte, 32)) || refs[r.Ref] || keys[ownerModeDigestV3(r.Key)] {
			return nil, ErrOwnerModeInvalidV3
		}
		refs[r.Ref] = true
		keys[ownerModeDigestV3(r.Key)] = true
		r.Key = bytes.Clone(r.Key)
		// Canonical DER SubjectPublicKeyInfo is the same representation as
		// the actual TLS leaf's public-key pin; never compare raw ED bytes
		// against DER digests.
		der, e := x509.MarshalPKIXPublicKey(r.Key)
		if e != nil || len(der) == 0 || signerSPKI[ownerModeDigestV3(der)] {
			return nil, ErrOwnerModeInvalidV3
		}
		signerSPKI[ownerModeDigestV3(der)] = true
	}
	return &bi2xC16RegistryVerifierV1{p: p, signerSPKI: signerSPKI}, nil
}
func bi2xRegSignatureV1(pin OwnerFeeSignerPinV1, domain string, raw, sig []byte, target any) bool {
	return len(sig) == 64 && len(raw) > 0 && len(raw) <= 8192 && ownerModeDecodeV3(raw, target, 8192) && ed25519.Verify(pin.Key, append([]byte(domain), raw...), sig)
}
func bi2xRegWindowV1(o, e, t, now int64) bool {
	return o > 0 && o <= t && t <= now && e > t && e-o <= 300
}

type bi2xRegistryStateV1 struct {
	root                                       BI2XRegistryRootAdmissionV1
	worker                                     BI2XRegistryWorkerV1
	child                                      BI2XRegistryChildV1
	claim                                      BI2XRegistryClaimV1
	cp                                         BI2XRegistryCheckpointV1
	workerHash, childHash, claimHash           string
	rootTime, workerTime, childTime, claimTime int64
}

func (v *bi2xC16RegistryVerifierV1) replay(rows []BI2XRegistryRecordV1, now int64) (bi2xRegistryStateV1, error) {
	var s bi2xRegistryStateV1
	bad := func() (bi2xRegistryStateV1, error) { return bi2xRegistryStateV1{}, ErrOwnerModeInvalidV3 }
	if v == nil || !v.p.Root.Valid() || len(rows) > BI2XRegistryMaxRecordsV1 || now <= 0 {
		return bad()
	}
	p := v.p
	nonces, hashes, workerLeases, processes := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var last int64
	for pos, r := range rows {
		if r.Revision != int64(pos)+1 || r.RegisteredUnix < last || r.RegisteredUnix > now || r.RegisteredUnix < 1 || len(r.Raw) == 0 || len(r.Raw) > 8192 || len(r.Signature) != 64 || len(r.Aux) > 8192 || len(r.AuxSignature) > 64 || hashes[r.EvidenceSHA256()] {
			return bad()
		}
		hashes[r.EvidenceSHA256()] = true
		last = r.RegisteredUnix
		var nonce string
		switch r.Kind {
		case "ROOT":
			if pos != 0 || !bi2xRegSignatureV1(p.RootSigner, BI2XRegistryRootDomainV1, r.Raw, r.Signature, &s.root) || ownerModeDigestV3(r.Raw) != p.RootSHA256 {
				return bad()
			}
			x := s.root
			if x.Version != 1 || x.Kind != "BI2X_V8_BOT_ROOT_ADMISSION" || x.Lane != BI2XRegistryLaneV1 || x.CustodyLane != BI2XRegistryCustodyV1 || x.Symbol != BI2XRegistrySymbolV1 ||
				x.DurableRootSHA256 != p.Root.DurableRootSHA256 || x.BotID != p.Root.BotID || x.OwnerID != p.Root.OwnerID || x.BotSpecSHA256 != p.Root.BotSpecSHA256 || x.ReleaseRef != p.Root.ReleaseRef || x.ReleaseEpoch != p.Root.ReleaseEpoch ||
				!bi2xC16IdentifierV1(x.RootRef) || !bi2xC16IdentifierV1(x.CustodyRef) || !bi2xC16IdentifierV1(x.FundingEvidenceRef) || (x.Strategy != "futures_dca" && x.Strategy != "futures_twap") || x.MaxOpenQtyRaw <= 0 ||
				x.NativeActorRole == bi2xRegistryOriginalReaderRoleV1 || x.NativeActorRole != p.NativeActorRole || x.FeeScopeApprovalRef != p.FeeScopeApprovalRef || x.FeeScopeApprovalSHA256 != p.FeeScopeApprovalSHA256 ||
				x.SignerRef != p.RootSigner.Ref || x.SignerKeySHA256 != ownerModeDigestV3(p.RootSigner.Key) || x.GrantIssuerRef != p.GrantIssuer.Ref || x.GrantIssuerKeySHA256 != ownerModeDigestV3(p.GrantIssuer.Key) || x.RegistryIssuerRef != p.WindowIssuer.Ref || x.RegistryIssuerKeySHA256 != ownerModeDigestV3(p.WindowIssuer.Key) ||
				x.InceptionEvidenceSHA256 != p.InceptionEvidenceSHA256 || !bi2xRegWindowV1(x.IssuedUnix, x.ExpiresUnix, r.RegisteredUnix, now) || x.ExpiresUnix > p.ApprovedUntilUnix {
				return bad()
			}
			var in BI2XRegistryInceptionV1
			if !bi2xRegSignatureV1(p.Inception, BI2XRegistryInceptionDomainV1, r.Aux, r.AuxSignature, &in) || ownerModeDigestV3(append(bytes.Clone(r.Aux), r.AuxSignature...)) != p.InceptionEvidenceSHA256 ||
				in.Version != 1 || in.Root != p.Root || in.SignerRef != p.Inception.Ref || in.ApprovalRef != p.InceptionApprovalRef || !bi2xC16IdentifierV1(in.Nonce) ||
				in.PriorInventorySHA256 != p.PriorInventorySHA256 || in.LegacyObligationSHA256 != p.LegacyObligationSHA256 || in.PredecessorFenceSHA256 != p.PredecessorFenceSHA256 || in.BirthReceiptSHA256 != p.BirthReceiptSHA256 ||
				!bi2xRegWindowV1(in.ObservedUnix, in.ExpiresUnix, r.RegisteredUnix, now) || in.ObservedUnix > x.IssuedUnix || x.ExpiresUnix > in.ExpiresUnix {
				return bad()
			}
			s.rootTime = r.RegisteredUnix
			nonce = in.Nonce
		case "WORKER":
			var x BI2XRegistryWorkerV1
			if pos == 0 || len(r.Aux) != 0 || len(r.AuxSignature) != 0 || !bi2xRegSignatureV1(p.Physical, BI2XRegistryWorkerDomainV1, r.Raw, r.Signature, &x) ||
				x.Version != 1 || x.Root != p.Root || x.RootSHA256 != p.RootSHA256 || x.InceptionEvidenceSHA256 != p.InceptionEvidenceSHA256 || x.SignerRef != p.Physical.Ref || x.ApprovalRef != p.PhysicalApprovalRef || !bi2xC16IdentifierV1(x.Nonce) ||
				!bi2xC16IdentifierV1(x.WorkerID) || x.WorkerGeneration != 1 || x.WorkerID != p.WorkerID || x.WorkerLeaseSHA256 != p.WorkerLeaseSHA256 || x.WriterID != p.WriterID || x.WriterGeneration != p.WriterGeneration || x.WriterLeaseSHA256 != p.WriterLeaseSHA256 || x.WorkerLeaseSHA256 == x.WriterLeaseSHA256 ||
				x.ObservedUnix <= max(s.rootTime, s.workerTime) || x.WorkerClaimEvidenceSHA256 != p.WorkerClaimEvidenceSHA256 || !bi2xC16DigestV1(x.ProcessIdentitySHA256) || !bi2xC16DigestV1(x.BirthObservationSHA256) || !bi2xC16DigestV1(x.PhysicalObservationSHA256) ||
				!bi2xRegWindowV1(x.ObservedUnix, x.ExpiresUnix, r.RegisteredUnix, now) || ((x.State == "BIRTH" || x.State == "ACTIVE") && x.ExpiresUnix > s.root.ExpiresUnix) {
				return bad()
			}
			old := s.worker
			if x.WorkerGeneration != old.WorkerGeneration {
				if x.WorkerGeneration != old.WorkerGeneration+1 || (old.WorkerGeneration > 0 && old.State != "TERMINATED_AND_EFFECT_FENCED") || x.Sequence != 1 || x.State != "BIRTH" || x.PreviousEvidenceSHA256 != "" || workerLeases[x.WorkerLeaseSHA256] || processes[x.ProcessIdentitySHA256] || x.ObservedUnix < old.ObservedUnix || x.WriterGeneration < old.WriterGeneration || (x.WriterGeneration == old.WriterGeneration && old.WorkerGeneration > 0 && (x.WriterID != old.WriterID || x.WriterLeaseSHA256 != old.WriterLeaseSHA256)) {
					return bad()
				}
				workerLeases[x.WorkerLeaseSHA256], processes[x.ProcessIdentitySHA256] = true, true
			} else {
				if x.Sequence != old.Sequence+1 || x.PreviousEvidenceSHA256 != s.workerHash || x.WorkerID != old.WorkerID || x.WorkerLeaseSHA256 != old.WorkerLeaseSHA256 || x.WriterID != old.WriterID || x.WriterGeneration != old.WriterGeneration || x.WriterLeaseSHA256 != old.WriterLeaseSHA256 || x.WorkerClaimEvidenceSHA256 != old.WorkerClaimEvidenceSHA256 || x.ProcessIdentitySHA256 != old.ProcessIdentitySHA256 || x.BirthObservationSHA256 != old.BirthObservationSHA256 || x.PhysicalObservationSHA256 == old.PhysicalObservationSHA256 || x.ObservedUnix < old.ObservedUnix {
					return bad()
				}
				if !((old.State == "BIRTH" || old.State == "ACTIVE") && (x.State == "ACTIVE" || x.State == "DISPATCH_STOPPED_AND_EFFECT_FENCED" || x.State == "TERMINATED_AND_EFFECT_FENCED") || old.State == "DISPATCH_STOPPED_AND_EFFECT_FENCED" && (x.State == "DISPATCH_STOPPED_AND_EFFECT_FENCED" || x.State == "TERMINATED_AND_EFFECT_FENCED")) {
					return bad()
				}
			}
			s.worker = x
			s.workerHash = r.EvidenceSHA256()
			s.workerTime = r.RegisteredUnix
			nonce = x.Nonce
		case "CHILD":
			var x BI2XRegistryChildV1
			if s.childHash != "" || s.worker.State != "ACTIVE" || len(r.Aux) != 0 || len(r.AuxSignature) != 0 || !bi2xRegSignatureV1(p.Child, BI2XRegistryChildDomainV1, r.Raw, r.Signature, &x) ||
				x.Version != 1 || x.Root != p.Root || x.RootSHA256 != p.RootSHA256 || x.SignerRef != p.Child.Ref || x.ApprovalRef != p.ChildApprovalRef || !bi2xC16IdentifierV1(x.Nonce) ||
				x.Strategy != s.root.Strategy || !bi2xC16DigestV1(x.CycleBindingSHA256) || !bi2xC16DigestV1(x.ChildPlanSHA256) || x.WorkerEvidenceSHA256 != s.workerHash || x.WorkerID != s.worker.WorkerID || x.WorkerGeneration != s.worker.WorkerGeneration || x.WorkerLeaseSHA256 != s.worker.WorkerLeaseSHA256 ||
				(x.Side != "LONG" && x.Side != "SHORT") || x.MarginMode != "ISOLATED" || x.OrderType != "MARKET" || x.TimeInForce != "IOC" || x.PostOnly || x.ReduceOnly ||
				x.ChildPlanSHA256 != BI2XRegistryChildPlanDigestV1(x) || x.ClientID != BI2XRegistryClientIDV1(x.ChildPlanSHA256) || x.OrderID != OwnerModeOrderIDV3(BI2XRegistrySymbolV1, p.Root.ReleaseRef, p.Root.OwnerID, x.ClientID) || x.QtyRaw <= 0 || x.QtyRaw > s.root.MaxOpenQtyRaw ||
				!bi2xRegWindowV1(x.ObservedUnix, x.ExpiresUnix, r.RegisteredUnix, now) || x.ObservedUnix < s.workerTime || x.ExpiresUnix > s.worker.ExpiresUnix {
				return bad()
			}
			s.child = x
			s.childHash = r.EvidenceSHA256()
			s.childTime = r.RegisteredUnix
			nonce = x.Nonce
		case "CLAIM":
			var x BI2XRegistryClaimV1
			if s.claimHash != "" || s.childHash == "" || s.worker.State != "ACTIVE" || !bi2xRegSignatureV1(p.Claim, BI2XRegistryClaimDomainV1, r.Raw, r.Signature, &x) ||
				x.Version != 1 || x.Root != p.Root || x.RootSHA256 != p.RootSHA256 || x.SignerRef != p.Claim.Ref || x.ApprovalRef != p.ClaimApprovalRef || !bi2xC16IdentifierV1(x.Nonce) || x.ExpectedRevision != int64(pos) ||
				x.ChildPlanSHA256 != s.child.ChildPlanSHA256 || x.CycleBindingSHA256 != s.child.CycleBindingSHA256 || x.ChildEvidenceSHA256 != s.childHash || x.ChildRegisteredUnix != s.childTime || x.WorkerEvidenceSHA256 != s.workerHash || x.WorkerRegisteredUnix != s.workerTime ||
				s.child.WorkerID != s.worker.WorkerID || s.child.WorkerGeneration != s.worker.WorkerGeneration || s.child.WorkerLeaseSHA256 != s.worker.WorkerLeaseSHA256 || x.WorkerID != s.worker.WorkerID || x.WorkerGeneration != s.worker.WorkerGeneration || x.WorkerLeaseSHA256 != s.worker.WorkerLeaseSHA256 ||
				x.WriterID != s.worker.WriterID || x.WriterGeneration != s.worker.WriterGeneration || x.WriterLeaseSHA256 != s.worker.WriterLeaseSHA256 || x.Slot != 0 || x.ClientID != s.child.ClientID || x.OrderID != s.child.OrderID || x.QtyRaw != s.child.QtyRaw ||
				!bi2xC16IdentifierV1(x.PlanRef) || !bi2xC16DigestV1(x.OuterPlanSHA256) || !bi2xRegWindowV1(x.ObservedUnix, x.ExpiresUnix, r.RegisteredUnix, now) || x.ObservedUnix < max(s.childTime, s.workerTime) || x.ExpiresUnix > min(s.child.ExpiresUnix, s.worker.ExpiresUnix) ||
				!bi2xRegSignatureV1(p.Checkpoint, BI2XRegistryCheckpointDomainV1, r.Aux, r.AuxSignature, &s.cp) || x.CheckpointManifestSHA256 != p.CheckpointManifestSHA256 || x.CheckpointSignatureSHA256 != p.CheckpointSignatureSHA256 || x.CheckpointManifestSHA256 != ownerModeDigestV3(r.Aux) || x.CheckpointSignatureSHA256 != ownerModeDigestV3(r.AuxSignature) {
				return bad()
			}
			c := s.cp
			if c.Version != 8 || c.Lane != BI2XRegistryLaneV1 || c.CustodyLane != BI2XRegistryCustodyV1 || c.Symbol != BI2XRegistrySymbolV1 || c.ReleaseRef != p.Root.ReleaseRef || c.ReleaseEpoch != p.Root.ReleaseEpoch || c.WriterID != x.WriterID || c.WriterGeneration != x.WriterGeneration || !bi2xC16IdentifierV1(c.CheckpointRef) || c.SourceSequence < 1 || c.BookSequence < 1 || !bi2xC16DigestV1(c.SourceSHA256) || !bi2xC16DigestV1(c.BookSHA256) || c.ObservedUnix < 1 || c.ObservedUnix > x.ObservedUnix || c.ExpiresUnix < x.ExpiresUnix {
				return bad()
			}
			s.claim = x
			s.claimHash = r.EvidenceSHA256()
			s.claimTime = r.RegisteredUnix
			nonce = x.Nonce
		default:
			return bad()
		}
		reserve := 0
		switch s.worker.State {
		case "BIRTH", "ACTIVE":
			reserve = 2
		case "DISPATCH_STOPPED_AND_EFFECT_FENCED":
			reserve = 1
		}
		if nonces[nonce] || pos+1+reserve > BI2XRegistryMaxRecordsV1 {
			return bad()
		}
		nonces[nonce] = true
	}
	return s, nil
}

// Validate the entire original chain before append and again after the
// store captures actual clocks. No duplicate is an authorization to resend.
func ownBI2XRegistryRowsV1(rows []BI2XRegistryRecordV1) ([]BI2XRegistryRecordV1, bool) {
	if len(rows) > BI2XRegistryMaxRecordsV1 {
		return nil, false
	}
	out := make([]BI2XRegistryRecordV1, len(rows))
	for i, x := range rows {
		if len(x.Raw) > 8192 || len(x.Signature) != 64 || len(x.Aux) > 8192 || len(x.AuxSignature) > 64 {
			return nil, false
		}
		x.Raw = bytes.Clone(x.Raw)
		x.Signature = bytes.Clone(x.Signature)
		x.Aux = append([]byte{}, x.Aux...)
		x.AuxSignature = append([]byte{}, x.AuxSignature...)
		out[i] = x
	}
	return out, true
}

type BI2XRegistryReadProofV1 struct {
	Version                   int                    `json:"version"`
	Root                      BI2XRegistryIdentityV1 `json:"root"`
	RootSHA256                string                 `json:"rootSha256"`
	SignerRef                 string                 `json:"signerRef"`
	ReaderApprovalRef         string                 `json:"readerApprovalRef"`
	SnapshotSHA256            string                 `json:"snapshotSha256"`
	Revision                  int64                  `json:"revision"`
	DurableChildClaimSHA256   string                 `json:"durableChildClaimSha256"`
	WorkerEvidenceSHA256      string                 `json:"workerEvidenceSha256"`
	ChildEvidenceSHA256       string                 `json:"childEvidenceSha256"`
	CheckpointManifestSHA256  string                 `json:"checkpointManifestSha256"`
	CheckpointSignatureSHA256 string                 `json:"checkpointSignatureSha256"`
	ObservedUnix              int64                  `json:"observedUnix"`
	ExpiresUnix               int64                  `json:"expiresUnix"`
}
type BI2XRegistryCurrentEvidenceV1 struct {
	ReaderApprovalRef                                                                                   string
	Root                                                                                                BI2XRegistryRootAdmissionV1
	Child                                                                                               BI2XRegistryChildV1
	Worker                                                                                              BI2XRegistryWorkerV1
	Claim                                                                                               BI2XRegistryClaimV1
	Checkpoint                                                                                          BI2XRegistryCheckpointV1
	SnapshotSHA256, ReadProofSHA256, DurableChildClaimSHA256, WorkerEvidenceSHA256, ChildEvidenceSHA256 string
	WorkerRegisteredUnix, ChildRegisteredUnix, ClaimRegisteredUnix, ExpiresUnix                         int64
}

// No exported field of this proof can be supplied by a caller. Its value
// may be inspected for exact native window construction, never a signer.
type bi2xC16RegistryCurrentV1 struct {
	evidence   BI2XRegistryCurrentEvidenceV1
	signerSPKI map[string]bool
}

func (v bi2xC16RegistryCurrentV1) Evidence() (BI2XRegistryCurrentEvidenceV1, bool) {
	return v.evidence, bi2xC16DigestV1(v.evidence.DurableChildClaimSHA256) && bi2xC16DigestV1(v.evidence.ReadProofSHA256)
}
func (v bi2xC16RegistryCurrentV1) ExpiresUnix() int64 { return v.evidence.ExpiresUnix }

// Pre-admitted independent reader signs the original actual current
// snapshot; no signing method or current authorization from opaque raw bytes.
func (v *bi2xC16RegistryVerifierV1) verifyCurrent(rows []BI2XRegistryRecordV1, raw, sig []byte, now int64) (bi2xC16RegistryCurrentV1, error) {
	var z bi2xC16RegistryCurrentV1
	rows, ok := ownBI2XRegistryRowsV1(rows)
	if !ok || len(raw) == 0 || len(raw) > 8192 || len(sig) != 64 {
		return z, ErrOwnerModeInvalidV3
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	s, e := v.replay(rows, now)
	if e != nil || s.claimHash == "" || s.worker.State != "ACTIVE" || s.claim.WorkerEvidenceSHA256 != s.workerHash || s.claim.ExpiresUnix <= now || s.cp.ExpiresUnix <= now {
		return z, ErrOwnerModeInvalidV3
	}
	snap, e := json.Marshal(rows)
	if e != nil {
		return z, ErrOwnerModeInvalidV3
	}
	h := ownerModeDigestV3(snap)
	var q BI2XRegistryReadProofV1
	if !bi2xRegSignatureV1(v.p.Reader, BI2XRegistryReadDomainV1, raw, sig, &q) || q.Version != 1 || q.Root != v.p.Root || q.RootSHA256 != v.p.RootSHA256 || q.SignerRef != v.p.Reader.Ref || q.ReaderApprovalRef != v.p.ReaderApprovalRef ||
		q.SnapshotSHA256 != h || q.Revision != int64(len(rows)) || q.DurableChildClaimSHA256 != s.claimHash || q.WorkerEvidenceSHA256 != s.workerHash || q.ChildEvidenceSHA256 != s.childHash ||
		q.CheckpointManifestSHA256 != s.claim.CheckpointManifestSHA256 || q.CheckpointSignatureSHA256 != s.claim.CheckpointSignatureSHA256 || q.ObservedUnix < s.claimTime || !bi2xRegWindowV1(q.ObservedUnix, q.ExpiresUnix, now, now) || q.ExpiresUnix > min(s.claim.ExpiresUnix, v.p.ApprovedUntilUnix) {
		return z, ErrOwnerModeInvalidV3
	}
	return bi2xC16RegistryCurrentV1{BI2XRegistryCurrentEvidenceV1{q.ReaderApprovalRef, s.root, s.child, s.worker, s.claim, s.cp, h, ownerModeDigestV3(append(bytes.Clone(raw), sig...)), s.claimHash, s.workerHash, s.childHash, s.workerTime, s.childTime, s.claimTime, q.ExpiresUnix}, v.signerSPKI}, nil
}

// C11 identifier/digest rules are identical to the original Bots registry.
func bi2xC16IdentifierV1(v string) bool {
	if len(v) == 0 || len(v) > 120 {
		return false
	}
	for i, c := range v {
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("_.:-", c)) {
			return false
		}
	}
	return true
}
func bi2xC16DigestV1(v string) bool { return ownerModeDigestsV3(v) }
func bi2xC16TypedDigestV1(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return ownerModeDigestV3(b)
}

const BI2XRegistryCurrentNativeOriginalKindV1 = "BI2X_V8_BOT_REGISTRY_CURRENT_NATIVE_ORIGINAL"

// Exact read-only first-slot preparation originals. NativePrestateOriginal
// preserves the actual protected reader's source/Book bytes. The claim's
// exact independently signed CP is separately retained; no writer token,
// signer credential, grant, actor admission, current trading or later slot
// is implied. Backend independently re-verifies every retained original.
type BI2XRegistryCurrentNativeOriginalV1 struct {
	Version                    int    `json:"version"`
	Kind                       string `json:"kind"`
	Lane                       string `json:"lane"`
	CustodyLane                string `json:"custodyLane"`
	DurableRootSHA256          string `json:"durableRootSha256"`
	RootAdmissionSHA256        string `json:"rootAdmissionSha256"`
	RegistryReaderApprovalRef  string `json:"registryReaderApprovalRef"`
	RegistrySnapshotSHA256     string `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256    string `json:"registryReadProofSha256"`
	DurableChildClaimSHA256    string `json:"durableChildClaimSha256"`
	RegistrySnapshotOriginal   []byte `json:"registrySnapshotOriginal"`
	RegistryReadProof          []byte `json:"registryReadProof"`
	RegistryReadSignature      []byte `json:"registryReadSignature"`
	NativePrestateOriginal     []byte `json:"nativePrestateOriginal"`
	NativePrestateSHA256       string `json:"nativePrestateSha256"`
	CheckpointManifestOriginal []byte `json:"checkpointManifestOriginal"`
	CheckpointSignature        []byte `json:"checkpointSignature"`
	ObservedUnix               int64  `json:"observedUnix"`
	ExpiresUnix                int64  `json:"expiresUnix"`
}

// VerifiedBI2XFeeBotC16PreissueV1 retains only cryptographically bound
// originals. The C16 outer envelope has no authenticated TLS transcript;
// this cannot attest a private source was contacted, prove live admission,
// issue any grant/window, or acknowledge an execution. The downstream
// independent operator must obtain actual protected current observations
// and independently verify native plan/recipient/mark/lease authorization.
type VerifiedBI2XFeeBotC16PreissueV1 struct {
	raw, outer                      []byte
	evidence                        BI2XRegistryCurrentEvidenceV1
	verifiedAtMillis, expiresMillis int64
}

// Originals uses the actual clock and returns owned pre-issue evidence only.
// No caller-supplied clock can extend the chain or make a historical proof current.
func (v VerifiedBI2XFeeBotC16PreissueV1) Originals() (raw, outer []byte, evidence BI2XRegistryCurrentEvidenceV1, expiresMillis int64, ok bool) {
	return v.originalsAt(time.Now().UnixMilli())
}
func (v VerifiedBI2XFeeBotC16PreissueV1) originalsAt(nowMS int64) ([]byte, []byte, BI2XRegistryCurrentEvidenceV1, int64, bool) {
	if !bi2xMillisV1(nowMS) || nowMS < v.verifiedAtMillis || nowMS >= v.expiresMillis || len(v.raw) == 0 || len(v.outer) == 0 || !bi2xC16DigestV1(v.evidence.DurableChildClaimSHA256) {
		return nil, nil, BI2XRegistryCurrentEvidenceV1{}, 0, false
	}
	return bytes.Clone(v.raw), bytes.Clone(v.outer), v.evidence, v.expiresMillis, true
}

// VerifyBI2XFeeBotC16PreissueV1 requires independently configured immutable
// C11 authority pins, not keys or approval refs selected from the incoming
// raw envelope. No standing writer token or certificate is supplied here.
func VerifyBI2XFeeBotC16PreissueV1(p BI2XRegistryPinsV1, raw, outer []byte) (VerifiedBI2XFeeBotC16PreissueV1, error) {
	v, err := verifyBI2XFeeBotC16PreissueAtV1(p, raw, outer, time.Now().UnixMilli())
	// A bounded expensive verification cannot return a fresh wrapper after
	// its actual clock horizon or after a backwards clock jump.
	now := time.Now().UnixMilli()
	if err != nil || now < v.verifiedAtMillis || now >= v.expiresMillis {
		return VerifiedBI2XFeeBotC16PreissueV1{}, ErrOwnerModeInvalidV3
	}
	return v, nil
}
func verifyBI2XFeeBotC16PreissueAtV1(p BI2XRegistryPinsV1, raw, outer []byte, nowMS int64) (VerifiedBI2XFeeBotC16PreissueV1, error) {
	fail := func() (VerifiedBI2XFeeBotC16PreissueV1, error) {
		return VerifiedBI2XFeeBotC16PreissueV1{}, ErrOwnerModeInvalidV3
	}
	if !bi2xMillisV1(nowMS) || len(raw) == 0 || len(raw) > 20<<20 || len(outer) == 0 || len(outer) > 2<<20 {
		return fail()
	}
	raw, outer = bytes.Clone(raw), bytes.Clone(outer)
	now := nowMS / 1000
	reg, err := newBI2XC16RegistryVerifierV1(p)
	if err != nil {
		return fail()
	}
	var v BI2XRegistryCurrentNativeOriginalV1
	if !ownerModeDecodeV3(raw, &v, 20<<20) || v.Version != 1 || v.Kind != BI2XRegistryCurrentNativeOriginalKindV1 || v.Lane != BI2XRegistryLaneV1 || v.CustodyLane != BI2XRegistryCustodyV1 || v.DurableRootSHA256 != p.Root.DurableRootSHA256 || v.RootAdmissionSHA256 != p.RootSHA256 || v.RegistryReaderApprovalRef != p.ReaderApprovalRef || len(v.RegistrySnapshotOriginal) == 0 || len(v.RegistrySnapshotOriginal) > 8<<20 || len(v.NativePrestateOriginal) == 0 || len(v.NativePrestateOriginal) > 7<<20 || ownerModeDigestV3(v.NativePrestateOriginal) != v.NativePrestateSHA256 || ownerModeDigestV3(v.RegistrySnapshotOriginal) != v.RegistrySnapshotSHA256 || ownerModeDigestV3(append(bytes.Clone(v.RegistryReadProof), v.RegistryReadSignature...)) != v.RegistryReadProofSHA256 {
		return fail()
	}
	var rows []BI2XRegistryRecordV1
	var q BI2XRegistryReadProofV1
	if !ownerModeDecodeV3(v.RegistrySnapshotOriginal, &rows, 8<<20) || !ownerModeDecodeV3(v.RegistryReadProof, &q, 8192) {
		return fail()
	}
	current, err := reg.verifyCurrent(rows, v.RegistryReadProof, v.RegistryReadSignature, now)
	x, ok := current.Evidence()
	if err != nil || !ok || v.RegistrySnapshotSHA256 != x.SnapshotSHA256 || v.RegistryReadProofSHA256 != x.ReadProofSHA256 || v.DurableChildClaimSHA256 != x.DurableChildClaimSHA256 || v.ObservedUnix < max(x.ClaimRegisteredUnix, q.ObservedUnix) || v.ObservedUnix > now || v.ExpiresUnix != min(x.ExpiresUnix, x.Checkpoint.ExpiresUnix) || v.ExpiresUnix <= now {
		return fail()
	}
	var claim *BI2XRegistryRecordV1
	for j := range rows {
		if rows[j].Kind == "CLAIM" {
			if claim != nil {
				return fail()
			}
			claim = &rows[j]
		}
	}
	if claim == nil || claim.EvidenceSHA256() != x.DurableChildClaimSHA256 || claim.RegisteredUnix != x.ClaimRegisteredUnix || !bytes.Equal(claim.Aux, v.CheckpointManifestOriginal) || !bytes.Equal(claim.AuxSignature, v.CheckpointSignature) || ownerModeDigestV3(v.CheckpointManifestOriginal) != x.Claim.CheckpointManifestSHA256 || ownerModeDigestV3(v.CheckpointSignature) != x.Claim.CheckpointSignatureSHA256 {
		return fail()
	}
	// C11 independently verifies the exact checkpoint signature above. Use
	// A/B's actual native V8 parser to require all rows/Book/source hashes,
	// not just the C12 top-level counts. Native raw JSON alone is unsigned.
	cp := BI2XFeeCheckpointV8(x.Checkpoint)
	nr, err := DecodeBI2XFeeNativePrestateV8(v.NativePrestateOriginal, cp.ReleaseRef, cp.ReleaseEpoch, cp.Symbol, cp.WriterID, cp.WriterGeneration)
	if err != nil || nr.SourceSequence != cp.SourceSequence || nr.BookSequence != cp.BookSequence || nr.SourceSHA256 != cp.SourceSHA256 || nr.BookSHA256 != cp.BookSHA256 {
		return fail()
	}
	img, ok := parseBI2XFeeNativeImagesV8(nr.SourceBytes, nr.BookBytes, cp)
	if !ok {
		return fail()
	}
	if ownerModeDigestV3(outer) != x.Claim.OuterPlanSHA256 {
		return fail()
	}
	op, err := DecodeBI2XFeeOpeningPlanV1(outer)
	if err != nil {
		return fail()
	}
	inner, err := DecodeBI2XAtomicPlanV1(op.InnerPlan)
	if err != nil {
		return fail()
	}
	plan, i := inner.Plan, inner.Plan.Intent
	if plan.PlanRef != x.Claim.PlanRef || plan.WriterID != cp.WriterID || plan.WriterGeneration != cp.WriterGeneration || plan.CheckpointRef != cp.CheckpointRef || plan.CheckpointSequence != cp.SourceSequence || plan.BookSequence != cp.BookSequence || plan.SourceHeadSHA256 != cp.SourceSHA256 || plan.BookHeadSHA256 != cp.BookSHA256 || i.ReleaseRef != cp.ReleaseRef || i.ReleaseEpoch != cp.ReleaseEpoch || i.Symbol != cp.Symbol || i.OwnerID != p.Root.OwnerID || i.ClientID != x.Child.ClientID || i.OrderID != x.Child.OrderID || i.Side != x.Child.Side || i.QtyRaw != x.Child.QtyRaw || i.CustodyRef != x.Root.CustodyRef || i.MarginMode != "ISOLATED" || i.OrderType != "MARKET" || i.TimeInForce != "IOC" || i.ReduceOnly || i.PostOnly || i.LotID != "" || i.LotVersion != 0 || i.LotSide != "" || i.LotQtyRaw != 0 || plan.ObservedUnix > now || plan.ExpiresUnix <= now {
		return fail()
	}
	if !bi2xC16PlanPrestateV1(op, plan, img.Source, x.Claim.OuterPlanSHA256) {
		return fail()
	}
	// The outer observation clock is not signed. It can reduce validity,
	// never extend the independent signed C11/read/checkpoint expiry. The
	// native mark's declared horizon can only reduce that bound as well;
	// separate native proof signatures/authorizer remain required.
	expires := min(v.ExpiresUnix*1000, plan.ExpiresUnix*1000, inner.Mark.ExpiresMillis)
	if expires <= nowMS {
		return fail()
	}
	return VerifiedBI2XFeeBotC16PreissueV1{raw: raw, outer: outer, evidence: x, verifiedAtMillis: nowMS, expiresMillis: expires}, nil
}

// Exact first candidate identity/known custody and maker projections only.
// See existing verifyBI2XFeeFreshImagePlanV8. Do not manufacture its
// authenticated-plan value: C16 has no independent fee recipient/owner/mark
// proof yet. The prestate has no typed actor prefix, so its exact candidate
// absence cannot prove no other BOT actor ever committed. Existing actual
// protected source, operator approval and transaction remain responsible.
func bi2xC16PlanPrestateV1(outer BI2XFeeOpeningPlanV1, p OwnerModePlanV3, s bi2xFeeNativeSourceV8, outerSHA string) bool {
	i := p.Intent
	for _, o := range s.Outcomes {
		if o.OuterPlanSHA256 == outerSHA {
			return false
		}
	}
	custody := bi2xFeeRowsV8(s.Custody, func(x bi2xFeeNativeCustodyV8) string { return x.OwnerID })
	orders := bi2xFeeRowsV8(s.Orders, func(x bi2xFeeNativeOrderV8) string { return x.ID })
	effects := map[string]bool{}
	for _, e := range s.Effects {
		effects[e.EffectID] = true
	}
	actualCustody := func(owner, ref string, rev int64, d string) bool {
		c, ok := custody[owner]
		return ok && c.CustodyRef == ref && c.Revision == rev && c.CustodySHA256 == d
	}
	oppositeLot := func(owner, side string) bool {
		for _, l := range s.Positions {
			if l.OwnerID == owner && l.QtyRaw > 0 && l.Side != side {
				return true
			}
		}
		return false
	}
	if !actualCustody(i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256) || oppositeLot(i.OwnerID, i.Side) {
		return false
	}
	for _, x := range s.Identities {
		if x.OrderID == i.OrderID || x.OwnerID == i.OwnerID && x.ClientID == i.ClientID {
			return false
		}
	}
	if _, ok := orders[i.OrderID]; ok {
		return false
	}
	if p.Reserve != nil && effects[p.Reserve.EffectID] || p.Remainder != nil && effects[p.Remainder.EffectID] || len(p.Fills) != len(outer.Fills) {
		return false
	}
	for j, f := range p.Fills {
		maker, ok := orders[f.MakerOrderID]
		mc, good := custody[f.MakerOwnerID]
		if !ok || !good || effects[f.Effect.EffectID] || maker.State != "OPEN" || maker.OwnerID != f.MakerOwnerID || maker.OwnerID == i.OwnerID || maker.Side != f.MakerSide || maker.Version != f.MakerOrderVersion || maker.RemainingRaw != f.MakerAvailableQtyRaw || maker.LimitRaw != f.PriceRaw || maker.CeilingRaw < maker.LimitRaw || maker.PolicyDigest != "\\x"+f.MakerPolicySHA256 || maker.TermsDigest != "\\x"+outer.Fills[j].MakerTermsSHA256 || mc.Revision != f.MakerCustodyVersion || mc.CustodySHA256 != f.MakerCustodySHA256 || oppositeLot(maker.OwnerID, maker.Side) {
			return false
		}
	}
	return true
}
