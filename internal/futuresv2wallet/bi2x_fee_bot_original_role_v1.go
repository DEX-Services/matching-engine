package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
)

const (
	BI2XFeeBotOriginalReadDomainV1 = "BITDX_FUTURES_BI2X_V8_BOT_ORIGINAL_READ_V1\n"
	bi2xFeeBotOriginalReadMaxV1    = 28 << 20
)

type BI2XFeeBotOriginalReadApprovalV1 struct {
	Version                          int    `json:"version"`
	Kind                             string `json:"kind"`
	Lane                             string `json:"lane"`
	CustodyLane                      string `json:"custodyLane"`
	ApprovalRef                      string `json:"approvalRef"`
	ReaderRole                       string `json:"readerRole"`
	ReviewerRef                      string `json:"reviewerRef"`
	ReviewerKeySHA256                string `json:"reviewerKeySha256"`
	ReleaseRef                       string `json:"releaseRef"`
	ReleaseEpoch                     int64  `json:"releaseEpoch"`
	Symbol                           string `json:"symbol"`
	PlanRef                          string `json:"planRef"`
	OuterPlanSHA256                  string `json:"outerPlanSha256"`
	NativeProofSHA256                string `json:"nativeProofSha256"`
	RootSHA256                       string `json:"rootSha256"`
	GrantSHA256                      string `json:"grantSha256"`
	RegistryWindowSHA256             string `json:"registryWindowSha256"`
	DurableChildClaimSHA256          string `json:"durableChildClaimSha256"`
	TransactionID                    string `json:"transactionId"`
	TerminalSHA256                   string `json:"terminalSha256"`
	ArchiveSHA256                    string `json:"archiveSha256"`
	ArchiveObservedMillis            int64  `json:"archiveObservedMillis"`
	NativeOutcomeSHA256              string `json:"nativeOutcomeSha256"`
	NativeEventSHA256                string `json:"nativeEventSha256"`
	CurrentWriterID                  string `json:"currentWriterId"`
	CurrentWriterGeneration          int64  `json:"currentWriterGeneration"`
	CurrentLeaseSHA256               string `json:"currentLeaseSha256"`
	CurrentCheckpointRef             string `json:"currentCheckpointRef"`
	CurrentCheckpointSHA256          string `json:"currentCheckpointSha256"`
	CurrentCheckpointSignatureSHA256 string `json:"currentCheckpointSignatureSha256"`
	CurrentSourceSequence            int64  `json:"currentSourceSequence"`
	CurrentBookSequence              int64  `json:"currentBookSequence"`
	CurrentSourceSHA256              string `json:"currentSourceSha256"`
	CurrentBookSHA256                string `json:"currentBookSha256"`
	CurrentDispatchSequence          int64  `json:"currentDispatchSequence"`
	ActorPrefixSHA256                string `json:"actorPrefixSha256"`
	RevealExpiredStandingProof       bool   `json:"revealExpiredStandingProof"`
	ApprovedUntilUnix                int64  `json:"approvedUntilUnix"`
}

type BI2XFeeBotOriginalReadPinsV1 struct {
	Reviewer, CurrentCheckpointSigner   OwnerFeeSignerPinV1
	ApprovalSHA256                      string
	ApprovalOriginal, ApprovalSignature []byte
}

type bi2xFeeBotOriginalReadEvidenceV1 struct {
	Version                        int    `json:"version"`
	Kind                           string `json:"kind"`
	Lane                           string `json:"lane"`
	CustodyLane                    string `json:"custodyLane"`
	ApprovalOriginalBytes          []byte `json:"approvalOriginalBytes"`
	ApprovalSignature              []byte `json:"approvalSignature"`
	OriginalPlanBytes              []byte `json:"originalPlanBytes"`
	OriginalNativeProofBytes       []byte `json:"originalNativeProofBytes"`
	RootOriginalBytes              []byte `json:"rootOriginalBytes"`
	RootSignature                  []byte `json:"rootSignature"`
	GrantOriginalBytes             []byte `json:"grantOriginalBytes"`
	GrantSignature                 []byte `json:"grantSignature"`
	RegistryWindowOriginalBytes    []byte `json:"registryWindowOriginalBytes"`
	RegistryWindowSignature        []byte `json:"registryWindowSignature"`
	TerminalOriginalBytes          []byte `json:"terminalOriginalBytes"`
	NativeOutcomeOriginalBytes     []byte `json:"nativeOutcomeOriginalBytes"`
	NativeEventOriginalBytes       []byte `json:"nativeEventOriginalBytes"`
	OldCheckpointOriginalBytes     []byte `json:"oldCheckpointOriginalBytes"`
	OldCheckpointSignature         []byte `json:"oldCheckpointSignature"`
	OldWriterLeaseSHA256           string `json:"oldWriterLeaseSha256"`
	ArchiveSHA256                  string `json:"archiveSha256"`
	ArchiveObservedMillis          int64  `json:"archiveObservedMillis"`
	NativeArchiveOriginalBytes     []byte `json:"nativeArchiveOriginalBytes"`
	PreSourceBytes                 []byte `json:"preSourceBytes"`
	PreBookBytes                   []byte `json:"preBookBytes"`
	PostSourceBytes                []byte `json:"postSourceBytes"`
	PostBookBytes                  []byte `json:"postBookBytes"`
	CurrentCheckpointOriginalBytes []byte `json:"currentCheckpointOriginalBytes"`
	CurrentCheckpointSignature     []byte `json:"currentCheckpointSignature"`
	CurrentSourceBytes             []byte `json:"currentSourceBytes"`
	CurrentBookBytes               []byte `json:"currentBookBytes"`
	ActorPrefixOriginalBytes       []byte `json:"actorPrefixOriginalBytes"`
}

type BI2XFeeBotVerifiedOriginalReadV1 struct {
	approval                                BI2XFeeBotOriginalReadApprovalV1
	approvalRaw, approvalSig                []byte
	approvalSHA, reviewKeySHA, reviewSigSHA string
	currentCP                               OwnerFeeSignerPinV1
}

func (v BI2XFeeBotVerifiedOriginalReadV1) Scope() BI2XFeeBotOriginalReadApprovalV1 {
	return v.approval
}

func (v BI2XFeeBotVerifiedOriginalReadV1) SQLCommitments() (string, string, string, string) {
	return v.approval.ApprovalRef, v.approvalSHA, v.reviewKeySHA, v.reviewSigSHA
}

// Approves only the scope of a fixed read. It is not a successful original
// read, independent original verification or release/admission authority.
func VerifyBI2XFeeBotOriginalReadApprovalV1(p BI2XFeeBotOriginalReadPinsV1, now int64) (BI2XFeeBotVerifiedOriginalReadV1, error) {
	var z BI2XFeeBotVerifiedOriginalReadV1
	fail := func() (BI2XFeeBotVerifiedOriginalReadV1, error) { return z, ErrOwnerModeInvalidV3 }
	if len(p.ApprovalOriginal) == 0 || len(p.ApprovalOriginal) > 16384 || len(p.ApprovalSignature) != 64 || !ownerModeValidDigestV3(p.ApprovalSHA256) {
		return fail()
	}
	raw, sig := bytes.Clone(p.ApprovalOriginal), bytes.Clone(p.ApprovalSignature)
	review, rok := ownBI2XFeeSignerV1(p.Reviewer)
	current, cok := ownBI2XFeeSignerV1(p.CurrentCheckpointSigner)
	var a BI2XFeeBotOriginalReadApprovalV1
	if !rok || !cok || review.Ref == current.Ref || bytes.Equal(review.Key, current.Key) ||
		ownerModeDigestV3(raw) != p.ApprovalSHA256 || !feeVerifyV1(review, BI2XFeeBotOriginalReadDomainV1, raw, sig) ||
		!ownerModeDecodeV3(raw, &a, 16384) || !bi2xFeeBotDocumentV1(a.Version, a.Kind, a.Lane, a.CustodyLane, "BI2X_V8_BOT_ORIGINAL_READ_APPROVAL") {
		return fail()
	}
	tx, txErr := strconv.ParseUint(a.TransactionID, 10, 64)
	if txErr != nil || tx < 3 || strconv.FormatUint(tx, 10) != a.TransactionID || a.Symbol != bi2xAtomicSymbol || a.ReleaseEpoch <= 0 ||
		a.ReaderRole != BI2XFeeBotNativeOriginalReadRoleV1 || a.ReviewerRef != review.Ref || a.ReviewerKeySHA256 != ownerModeDigestV3(review.Key) ||
		a.CurrentWriterID == review.Ref || a.CurrentWriterID == current.Ref ||
		!ownerModeIDsV3(a.ApprovalRef, a.ReleaseRef, a.PlanRef, a.CurrentWriterID, a.CurrentCheckpointRef) ||
		!ownerModeDigestsV3(a.OuterPlanSHA256, a.NativeProofSHA256, a.RootSHA256, a.GrantSHA256, a.RegistryWindowSHA256, a.DurableChildClaimSHA256,
			a.TerminalSHA256, a.ArchiveSHA256, a.NativeOutcomeSHA256, a.NativeEventSHA256, a.CurrentLeaseSHA256, a.CurrentCheckpointSHA256,
			a.CurrentCheckpointSignatureSHA256, a.CurrentSourceSHA256, a.CurrentBookSHA256, a.ActorPrefixSHA256) ||
		!bi2xMillisV1(a.ArchiveObservedMillis) || now <= 0 || a.ArchiveObservedMillis/1000 > now || a.ApprovedUntilUnix <= now || a.ApprovedUntilUnix > maxBI2XFeeBotUnixV1 ||
		a.CurrentWriterGeneration <= 0 || a.CurrentSourceSequence <= 0 || a.CurrentBookSequence <= 0 || a.CurrentDispatchSequence <= 0 || a.CurrentDispatchSequence > 4096 {
		return fail()
	}
	return BI2XFeeBotVerifiedOriginalReadV1{a, raw, sig, p.ApprovalSHA256, ownerModeDigestV3(review.Key), ownerModeDigestV3(sig), current}, nil
}

type bi2xFeeBotActorPrefixV1 struct {
	DispatchNo      int64   `json:"dispatchNo"`
	ActorKind       string  `json:"actorKind"`
	OuterPlanSHA256 string  `json:"outerPlanSha256"`
	EventSHA256     string  `json:"eventSha256"`
	TerminalSHA256  *string `json:"terminalSha256"`
	ArchiveSHA256   *string `json:"archiveSha256"`
}

func bi2xFeeBotVerifyPrefixV1(raw []byte, a BI2XFeeBotOriginalReadApprovalV1, terminal BI2XFeeBotNativeTerminalV1) bool {
	var entries []json.RawMessage
	if !rnDecodeV1(raw, &entries, 1<<20) || int64(len(entries)) != a.CurrentDispatchSequence ||
		terminal.DispatchNo <= 0 || terminal.DispatchNo > int64(len(entries)) {
		return false
	}
	outcomes := map[string]bool{}
	for i, raw := range entries {
		var row bi2xFeeBotActorPrefixV1
		if !feeReadOutcomeObjectV1(raw, &row, strings.Fields("dispatchNo actorKind outerPlanSha256 eventSha256 terminalSha256 archiveSha256"),
			map[string]bool{"terminalSha256": true, "archiveSha256": true}) || row.DispatchNo != int64(i)+1 ||
			!ownerModeDigestsV3(row.OuterPlanSHA256, row.EventSHA256) || outcomes[row.OuterPlanSHA256] {
			return false
		}
		outcomes[row.OuterPlanSHA256] = true
		switch row.ActorKind {
		case "BOT":
			if row.TerminalSHA256 == nil || row.ArchiveSHA256 == nil || !ownerModeDigestsV3(*row.TerminalSHA256, *row.ArchiveSHA256) {
				return false
			}
		case "OWNER":
			if row.TerminalSHA256 != nil || row.ArchiveSHA256 != nil {
				return false
			}
		default:
			return false
		}
		if row.DispatchNo == terminal.DispatchNo && (row.ActorKind != "BOT" || row.OuterPlanSHA256 != a.OuterPlanSHA256 || row.EventSHA256 != a.NativeEventSHA256 ||
			*row.TerminalSHA256 != a.TerminalSHA256 || *row.ArchiveSHA256 != a.ArchiveSHA256) {
			return false
		}
	}
	return true
}

// MatchReadOnlyResult returns only the original raw evidence bound to this
// independent approval and current signed checkpoint. Its output must not
// advance a Bot or publish an event. A separate original verifier checks
// old execution pins and retained native originals before any later use.
func (v BI2XFeeBotVerifiedOriginalReadV1) MatchReadOnlyResult(raw []byte, now int64) ([]byte, error) {
	a := v.approval
	if len(v.approvalRaw) == 0 || now <= 0 || now >= a.ApprovedUntilUnix || len(raw) == 0 || len(raw) > bi2xFeeBotOriginalReadMaxV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	raw = bytes.Clone(raw)
	var z bi2xFeeBotOriginalReadEvidenceV1
	var t BI2XFeeBotNativeTerminalV1
	var grant BI2XFeeBotOpenGrantV1
	var cp BI2XFeeCheckpointV8
	cpContext := bi2xFeePlanContextV1{release: a.ReleaseRef, symbol: a.Symbol, writer: a.CurrentWriterID, checkpoint: a.CurrentCheckpointRef,
		sourceHash: a.CurrentSourceSHA256, bookHash: a.CurrentBookSHA256, epoch: a.ReleaseEpoch, generation: a.CurrentWriterGeneration,
		sourceSeq: a.CurrentSourceSequence, bookSeq: a.CurrentBookSequence, observed: now, expires: a.ApprovedUntilUnix}
	if !rnDecodeV1(raw, &z, bi2xFeeBotOriginalReadMaxV1) ||
		!feeReadOutcomeObjectV1(raw, &z, strings.Fields("version kind lane custodyLane approvalOriginalBytes approvalSignature originalPlanBytes originalNativeProofBytes rootOriginalBytes rootSignature grantOriginalBytes grantSignature registryWindowOriginalBytes registryWindowSignature terminalOriginalBytes nativeOutcomeOriginalBytes nativeEventOriginalBytes oldCheckpointOriginalBytes oldCheckpointSignature oldWriterLeaseSha256 archiveSha256 archiveObservedMillis nativeArchiveOriginalBytes preSourceBytes preBookBytes postSourceBytes postBookBytes currentCheckpointOriginalBytes currentCheckpointSignature currentSourceBytes currentBookBytes actorPrefixOriginalBytes"),
			map[string]bool{"nativeArchiveOriginalBytes": true}) ||
		!bi2xFeeBotDocumentV1(z.Version, z.Kind, z.Lane, z.CustodyLane, "BI2X_V8_BOT_ORIGINAL_READ") ||
		!bytes.Equal(v.approvalRaw, z.ApprovalOriginalBytes) || !bytes.Equal(v.approvalSig, z.ApprovalSignature) ||
		a.OuterPlanSHA256 != ownerModeDigestV3(z.OriginalPlanBytes) || a.NativeProofSHA256 != ownerModeDigestV3(z.OriginalNativeProofBytes) ||
		a.RootSHA256 != ownerModeDigestV3(z.RootOriginalBytes) || len(z.RootSignature) != 64 ||
		a.GrantSHA256 != ownerModeDigestV3(z.GrantOriginalBytes) || len(z.GrantSignature) != 64 ||
		a.RegistryWindowSHA256 != ownerModeDigestV3(z.RegistryWindowOriginalBytes) || len(z.RegistryWindowSignature) != 64 ||
		a.TerminalSHA256 != ownerModeDigestV3(z.TerminalOriginalBytes) || a.NativeOutcomeSHA256 != ownerModeDigestV3(z.NativeOutcomeOriginalBytes) ||
		a.NativeEventSHA256 != ownerModeDigestV3(z.NativeEventOriginalBytes) || a.ArchiveSHA256 != z.ArchiveSHA256 || a.ArchiveObservedMillis != z.ArchiveObservedMillis ||
		a.CurrentCheckpointSHA256 != ownerModeDigestV3(z.CurrentCheckpointOriginalBytes) || a.CurrentCheckpointSignatureSHA256 != ownerModeDigestV3(z.CurrentCheckpointSignature) ||
		a.CurrentSourceSHA256 != ownerModeDigestV3(z.CurrentSourceBytes) || a.CurrentBookSHA256 != ownerModeDigestV3(z.CurrentBookBytes) ||
		a.ActorPrefixSHA256 != ownerModeDigestV3(z.ActorPrefixOriginalBytes) ||
		!nativeBI2XFeeCheckpointV8(z.CurrentCheckpointOriginalBytes, z.CurrentCheckpointSignature, v.currentCP, cpContext, now) ||
		!rnDecodeV1(z.TerminalOriginalBytes, &t, bi2xFeeBotTerminalMaxV1) ||
		!bi2xFeeBotDocumentV1(t.Version, t.Kind, t.Lane, t.CustodyLane, "BI2X_V8_BOT_OPEN_ORIGINAL") ||
		t.PlanRef != a.PlanRef || t.ReleaseRef != a.ReleaseRef || t.ReleaseEpoch != a.ReleaseEpoch || t.Symbol != a.Symbol ||
		t.TransactionID != a.TransactionID || t.OuterPlanSHA256 != a.OuterPlanSHA256 || t.NativeProofSHA256 != a.NativeProofSHA256 ||
		t.RootSHA256 != a.RootSHA256 || t.GrantSHA256 != a.GrantSHA256 || t.RegistryWindowSHA256 != a.RegistryWindowSHA256 ||
		t.DurableChildClaimSHA256 != a.DurableChildClaimSHA256 || t.NativeOutcomeSHA256 != a.NativeOutcomeSHA256 || t.NativeEventSHA256 != a.NativeEventSHA256 ||
		(t.TerminalDisposition != "TERMINAL_WITH_FILL" && t.TerminalDisposition != "TERMINAL_ZERO_FILL") ||
		!ownerModeDecodeV3(z.GrantOriginalBytes, &grant, bi2xFeeBotMaxDocumentV1) ||
		!ownerModeValidDigestV3(z.OldWriterLeaseSHA256) || z.OldWriterLeaseSHA256 != grant.LeaseSHA256 ||
		grant.RegistryWindowSignatureSHA256 != ownerModeDigestV3(z.RegistryWindowSignature) ||
		grant.CheckpointManifestSHA256 != ownerModeDigestV3(z.OldCheckpointOriginalBytes) || grant.CheckpointSignatureSHA256 != ownerModeDigestV3(z.OldCheckpointSignature) ||
		!ownerModeDecodeV3(z.OldCheckpointOriginalBytes, &cp, 8192) ||
		cp.Version != 8 || cp.Lane != BI2XFeeLaneV1 || cp.CustodyLane != BI2XAtomicCustodyLaneV1 ||
		cp.ReleaseRef != t.ReleaseRef || cp.ReleaseEpoch != t.ReleaseEpoch || cp.Symbol != t.Symbol || cp.CheckpointRef != grant.CheckpointRef ||
		cp.WriterID != t.WriterID || cp.WriterGeneration != t.WriterGeneration || cp.SourceSequence != grant.SourceSequence || cp.BookSequence != grant.BookSequence ||
		cp.SourceSHA256 != grant.SourceSHA256 || cp.BookSHA256 != grant.BookSHA256 || t.PreSourceSHA256 != cp.SourceSHA256 || t.PreBookSHA256 != cp.BookSHA256 ||
		grant.PlanRef != t.PlanRef || grant.OuterPlanSHA256 != t.OuterPlanSHA256 || grant.NativeProofSHA256 != t.NativeProofSHA256 ||
		grant.RootSHA256 != t.RootSHA256 || grant.DurableChildClaimSHA256 != t.DurableChildClaimSHA256 ||
		grant.IssuedUnix > a.ArchiveObservedMillis/1000 || a.ArchiveObservedMillis/1000 > t.DecisionUnix || t.DecisionUnix >= grant.ExpiresUnix ||
		t.PreSourceSHA256 != ownerModeDigestV3(z.PreSourceBytes) || t.PreBookSHA256 != ownerModeDigestV3(z.PreBookBytes) ||
		t.PostSourceSHA256 != ownerModeDigestV3(z.PostSourceBytes) || t.PostBookSHA256 != ownerModeDigestV3(z.PostBookBytes) ||
		a.CurrentSourceSequence <= cp.SourceSequence || a.CurrentBookSequence <= cp.BookSequence ||
		a.CurrentSourceSequence-cp.SourceSequence != a.CurrentBookSequence-cp.BookSequence ||
		(a.CurrentSourceSequence-1 == cp.SourceSequence && a.CurrentWriterGeneration == t.WriterGeneration && a.CurrentSourceSHA256 != t.PostSourceSHA256) ||
		(a.CurrentBookSequence-1 == cp.BookSequence && a.CurrentBookSHA256 != t.PostBookSHA256) ||
		a.CurrentWriterGeneration < t.WriterGeneration ||
		(a.CurrentWriterGeneration == t.WriterGeneration && (a.CurrentWriterID != t.WriterID || a.CurrentLeaseSHA256 != z.OldWriterLeaseSHA256)) ||
		(a.CurrentWriterGeneration > t.WriterGeneration && a.CurrentLeaseSHA256 == z.OldWriterLeaseSHA256) ||
		!bi2xFeeBotVerifyPrefixV1(z.ActorPrefixOriginalBytes, a, t) {
		return nil, ErrOwnerModeInvalidV3
	}
	if !a.RevealExpiredStandingProof {
		if z.NativeArchiveOriginalBytes != nil {
			return nil, ErrOwnerModeInvalidV3
		}
		return raw, nil
	}
	var archive bi2xFeeBotNativeArchiveV1
	var lease bi2xFeeReaderLeaseEnvelopeV8
	var claims bi2xFeeReaderLeaseClaimsV8
	if a.ArchiveSHA256 != ownerModeDigestV3(z.NativeArchiveOriginalBytes) ||
		!ownerModeDecodeV3(z.NativeArchiveOriginalBytes, &archive, bi2xFeeBotNativeArchiveMaxV1) ||
		!bi2xFeeBotDocumentV1(archive.Version, archive.Kind, archive.Lane, archive.CustodyLane, bi2xFeeBotNativeArchiveKindV1) ||
		archive.OuterPlanSHA256 != a.OuterPlanSHA256 || archive.NativeProofSHA256 != a.NativeProofSHA256 ||
		!ownerModeDecodeV3(bytes.TrimSpace(archive.StandingReaderOriginal), &lease, 8192) || len(lease.Signature) != 64 ||
		!ownerModeDecodeV3(lease.Claims, &claims, 8192) || claims.Role != "BI2X_MARK_READER" || claims.Status != "active" ||
		claims.ExpiresUnixMS <= a.ArchiveObservedMillis || claims.ExpiresUnixMS > now*1000 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}

func (v BI2XFeeBotVerifiedOriginalReadV1) originalSignerRolesDisjointV1(h bi2xFeeBotOriginalReadEvidenceV1, old BI2XFeeBotOpenPinsV1) bool {
	var n bi2xFeeNativeTranscriptV8
	var root BI2XFeeBotRootV1
	var grant BI2XFeeBotOpenGrantV1
	var window BI2XFeeBotRegistryWindowV1
	if !ownerModeDecodeV3(h.OriginalNativeProofBytes, &n, 131072) || n.Mark == nil || n.Recipient == nil ||
		!ownerModeDecodeV3(h.RootOriginalBytes, &root, bi2xFeeBotMaxDocumentV1) ||
		!ownerModeDecodeV3(h.GrantOriginalBytes, &grant, bi2xFeeBotMaxDocumentV1) ||
		!ownerModeDecodeV3(h.RegistryWindowOriginalBytes, &window, bi2xFeeBotMaxDocumentV1) {
		return false
	}
	curr := ownerModeDigestV3(v.currentCP.Key)
	if v.approval.ReviewerRef == grant.WriterID || v.currentCP.Ref == grant.WriterID ||
		v.approval.ReviewerRef == n.Checkpoint.SignerRef || v.approval.CurrentWriterID == n.Checkpoint.SignerRef || v.reviewKeySHA == n.Checkpoint.KeySHA256 ||
		(v.currentCP.Ref == n.Checkpoint.SignerRef) != (curr == n.Checkpoint.KeySHA256) {
		return false
	}
	roles := []bi2xFeeNativeSignerTranscriptV8{n.Owner, n.Policy, n.Mark.bi2xFeeNativeSignerTranscriptV8, n.Recipient.bi2xFeeNativeSignerTranscriptV8,
		{SignerRef: old.Native.ReaderIssuer.Ref, KeySHA256: n.Mark.ReaderIssuerKeySHA256},
		{SignerRef: root.SignerRef, KeySHA256: root.SignerKeySHA256},
		{SignerRef: grant.IssuerRef, KeySHA256: grant.IssuerKeySHA256},
		{SignerRef: window.IssuerRef, KeySHA256: window.IssuerKeySHA256}}
	for _, x := range n.Consents {
		roles = append(roles, x.bi2xFeeNativeSignerTranscriptV8)
	}
	for _, role := range roles {
		if !ownerModeIDsV3(role.SignerRef) || !ownerModeValidDigestV3(role.KeySHA256) ||
			role.SignerRef == v.approval.ReviewerRef || role.SignerRef == v.currentCP.Ref || role.SignerRef == v.approval.CurrentWriterID || role.KeySHA256 == v.reviewKeySHA || role.KeySHA256 == curr {
			return false
		}
	}
	return true
}

// MatchHistoricalTerminal is an independent receipt parity check, NOT
// replay, grant, ACK or cash authority. It requires the fixed current read
// scope, authentic expired standing claim archive, separate externally
// retained ORIGINAL signer pins and exact original root/child/registry.
func (v BI2XFeeBotVerifiedOriginalReadV1) MatchHistoricalTerminal(raw []byte, originalPins BI2XFeeBotOpenPinsV1, now int64) (BI2XFeeBotNativeMatchedResultV1, error) {
	var z BI2XFeeBotNativeMatchedResultV1
	if !v.approval.RevealExpiredStandingProof {
		return z, ErrOwnerModeInvalidV3
	}
	match, err := v.MatchReadOnlyResult(raw, now)
	if err != nil {
		return z, err
	}
	var h bi2xFeeBotOriginalReadEvidenceV1
	var archive bi2xFeeBotNativeArchiveV1
	if !rnDecodeV1(match, &h, bi2xFeeBotOriginalReadMaxV1) || !v.originalSignerRolesDisjointV1(h, originalPins) ||
		!ownerModeDecodeV3(h.NativeArchiveOriginalBytes, &archive, bi2xFeeBotNativeArchiveMaxV1) ||
		verifyRetainedBI2XFeeNativeProofV1(h.NativeArchiveOriginalBytes, h.OriginalPlanBytes, h.OriginalNativeProofBytes, originalPins.Native, h.OldWriterLeaseSHA256, h.ArchiveObservedMillis) != nil {
		return z, ErrOwnerModeInvalidV3
	}
	v8, err := VerifyBI2XFeeBotRetainedOpenV1(h.OriginalPlanBytes, BI2XFeeBotOpenProofV1{
		Native: archive.proof(), Root: h.RootOriginalBytes, RootSignature: h.RootSignature,
		Grant: h.GrantOriginalBytes, GrantSignature: h.GrantSignature, RegistryWindow: h.RegistryWindowOriginalBytes, RegistrySignature: h.RegistryWindowSignature,
	}, originalPins, h.OldWriterLeaseSHA256, h.ArchiveObservedMillis)
	if err != nil || !bytes.Equal(v8.archive, h.NativeArchiveOriginalBytes) || !bytes.Equal(v8.candidate.originals.NativeProof, h.OriginalNativeProofBytes) {
		return z, ErrOwnerModeInvalidV3
	}
	ret, err := json.Marshal(bi2xFeeBotNativeReturnV1{
		1, "BI2X_V8_BOT_OPEN_RETURN", h.TerminalOriginalBytes, h.NativeOutcomeOriginalBytes, h.NativeEventOriginalBytes, h.ArchiveSHA256, h.ArchiveObservedMillis,
	})
	if err != nil {
		return z, ErrOwnerModeInvalidV3
	}
	matched, err := v8.MatchNativeReturn(ret)
	if err != nil || !bi2xFeeBotHistoricalDeltaV1(h, matched.Terminal, archive, v8.current) {
		return z, ErrOwnerModeInvalidV3
	}
	return matched, nil
}

// Reuse the exact V8 native cash/hold/lot/recipient economic projection.
// The local envelope is an adapter for the old delta helper, not a newly
// produced signed OWNER recovery manifest.
func bi2xFeeBotHistoricalDeltaV1(h bi2xFeeBotOriginalReadEvidenceV1, t BI2XFeeBotNativeTerminalV1, archive bi2xFeeBotNativeArchiveV1, recipient BI2XFeeVerifiedCurrentRecipientsV1) bool {
	var original, current BI2XFeeCheckpointV8
	var event BI2XFeeNativeEventV8
	c, ok := bi2xFeeContextV1(h.OriginalPlanBytes, "OPEN")
	if !ok || !bytes.Equal(h.OldCheckpointOriginalBytes, archive.CheckpointOriginal) || !bytes.Equal(h.OldCheckpointSignature, archive.CheckpointSignature) ||
		!ownerModeDecodeV3(h.OldCheckpointOriginalBytes, &original, 8192) || !ownerModeDecodeV3(h.CurrentCheckpointOriginalBytes, &current, 8192) ||
		!rnDecodeV1(h.NativeEventOriginalBytes, &event, 8192) {
		return false
	}
	native, err := DecodeBI2XFeeNativeOutcomeWithRecipientsV8(h.NativeOutcomeOriginalBytes, h.OriginalPlanBytes, "OPEN", recipient)
	if err != nil || native.DecisionUnix > current.ObservedUnix {
		return false
	}
	pre, pOK := parseBI2XFeeNativeImagesV8(h.PreSourceBytes, h.PreBookBytes, original)
	post, qOK := parseBI2XFeeNativeImagesV8(h.PostSourceBytes, h.PostBookBytes,
		bi2xFeeCheckpointForImageV8(c, native.SourceSequence, native.BookSequence, t.PostSourceSHA256, t.PostBookSHA256))
	live, lOK := parseBI2XFeeNativeImagesV8(h.CurrentSourceBytes, h.CurrentBookBytes, current)
	if !pOK || !qOK || !lOK || !bi2xFeeOriginalRecipientPreimageV8(archive.CurrentRecipientOriginal, pre.Source) {
		return false
	}
	if current.SourceSequence == native.SourceSequence && current.WriterGeneration > original.WriterGeneration {
		a, b := live.Source, post.Source
		a.WriterID, a.WriterGeneration = b.WriterID, b.WriterGeneration
		if !reflect.DeepEqual(a, b) {
			return false
		}
	}
	var rows []bi2xFeeBotActorPrefixV1
	if !rnDecodeV1(h.ActorPrefixOriginalBytes, &rows, 1<<20) || len(rows) != len(live.Source.Outbox) || len(post.Source.Outbox) > len(live.Source.Outbox) {
		return false
	}
	for i, e := range live.Source.Outbox {
		if e.DispatchNo != rows[i].DispatchNo || e.OuterPlanSHA256 != rows[i].OuterPlanSHA256 || e.EventSHA256 != rows[i].EventSHA256 ||
			(i < len(post.Source.Outbox) && e != post.Source.Outbox[i]) {
			return false
		}
	}
	return verifyBI2XFeeRecoveryDeltaV8(bi2xFeeRecoveryEnvelopeV8{
		signed: BI2XFeeRecoveryManifestV8{Lane: BI2XFeeLaneV1, ReleaseRef: t.ReleaseRef, ReleaseEpoch: t.ReleaseEpoch, Symbol: t.Symbol,
			Kind: "OPEN", PlanRef: t.PlanRef, OuterPlanSHA256: t.OuterPlanSHA256, InnerPlanSHA256: t.InnerPlanSHA256,
			OutcomeSHA256: t.NativeOutcomeSHA256, EventSHA256: t.NativeEventSHA256, PostSourceSequence: native.SourceSequence,
			PostBookSequence: native.BookSequence, ObservedUnix: current.ObservedUnix},
		read: BI2XFeeNativeReadV8{CurrentRecipientProofBytes: archive.CurrentRecipientOriginal}, nativeContext: c, originalCheckpoint: original,
		currentCheckpoint: current, pre: pre, post: post, event: event, originalAuthMillis: h.ArchiveObservedMillis,
	}, native, h.OriginalPlanBytes)
}
