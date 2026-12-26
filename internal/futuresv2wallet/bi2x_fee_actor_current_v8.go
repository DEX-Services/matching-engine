package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
)

const (
	BI2XFeeActorCurrentReaderRoleV8   = "bitdx_futures_bi2x_fee_actor_current_reader"
	BI2XFeeActorCurrentDomainV8       = "BITDX_FUTURES_BI2X_V8_ACTOR_CURRENT_READ_V1\n"
	BI2XFeeActorCurrentApprovalKindV8 = "BI2X_V8_ACTOR_CURRENT_READ_APPROVAL"
	BI2XFeeActorCurrentOriginalKindV8 = "BI2X_V8_ACTOR_CURRENT_ORIGINAL"
	bi2xFeeActorCurrentApprovalMaxV8  = 16 << 10
	bi2xFeeActorCurrentPrefixMaxV8    = 1 << 20
	bi2xFeeActorCurrentReadMaxV8      = 12 << 20
)

// Exact ordered canonical signed observer manifest. The current reader
// independently compares its fixed physical role and current actual raw
// checkpoint/Source/Book/actor prefix. Neither this document nor our
// comparison is a current physical BOT fence or order permission.
type BI2XFeeActorCurrentApprovalV8 struct {
	Version                   int    `json:"version"`
	Kind                      string `json:"kind"`
	Lane                      string `json:"lane"`
	CustodyLane               string `json:"custodyLane"`
	ApprovalRef               string `json:"approvalRef"`
	ReaderRole                string `json:"readerRole"`
	ObserverRef               string `json:"observerRef"`
	ObserverKeySHA256         string `json:"observerKeySha256"`
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	Symbol                    string `json:"symbol"`
	WriterID                  string `json:"writerId"`
	WriterGeneration          int64  `json:"writerGeneration"`
	LeaseSHA256               string `json:"leaseSha256"`
	CheckpointRef             string `json:"checkpointRef"`
	CheckpointManifestSHA256  string `json:"checkpointManifestSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	CheckpointSignerRef       string `json:"checkpointSignerRef"`
	CheckpointSignerKeySHA256 string `json:"checkpointSignerKeySha256"`
	SourceSequence            int64  `json:"sourceSequence"`
	BookSequence              int64  `json:"bookSequence"`
	DispatchSequence          int64  `json:"dispatchSequence"`
	SourceSHA256              string `json:"sourceSha256"`
	BookSHA256                string `json:"bookSha256"`
	ActorPrefixSHA256         string `json:"actorPrefixSha256"`
	ObservedUnix              int64  `json:"observedUnix"`
	ExpiresUnix               int64  `json:"expiresUnix"`
}

// This exact independently configured approval/scope and authority roster
// is supplied separately from the response. OtherAuthorities is the actual
// distinct non-observer/non-current-CP roster, not a list chosen by the
// observer from its own signed payload. No real lease token is present.
type BI2XFeeActorCurrentPinsV8 struct {
	Observer, Checkpoint                                                                                   OwnerFeeSignerPinV1
	ApprovalRef, ApprovalSHA256, ReleaseRef, Symbol, WriterID, LeaseSHA256, CheckpointRef, NativeActorRole string
	ReleaseEpoch, WriterGeneration, ApprovedUntilUnix                                                      int64
	OtherAuthorities                                                                                       []OwnerFeeSignerPinV1
}

// These JSONB response objects may preserve PostgreSQL key order/spacing;
// all physical originals are retained as exact raw bytes. The observer
// signed approval is separately canonical and content bound.
type BI2XFeeActorCurrentOriginalV8 struct {
	Version                    int    `json:"version"`
	Kind                       string `json:"kind"`
	Lane                       string `json:"lane"`
	CustodyLane                string `json:"custodyLane"`
	ApprovalRef                string `json:"approvalRef"`
	ApprovalSHA256             string `json:"approvalSha256"`
	ReleaseRef                 string `json:"releaseRef"`
	ReleaseEpoch               int64  `json:"releaseEpoch"`
	Symbol                     string `json:"symbol"`
	WriterID                   string `json:"writerId"`
	WriterGeneration           int64  `json:"writerGeneration"`
	LeaseSHA256                string `json:"leaseSha256"`
	CheckpointRef              string `json:"checkpointRef"`
	SourceSequence             int64  `json:"sourceSequence"`
	BookSequence               int64  `json:"bookSequence"`
	DispatchSequence           int64  `json:"dispatchSequence"`
	SourceSHA256               string `json:"sourceSha256"`
	BookSHA256                 string `json:"bookSha256"`
	ActorPrefixSHA256          string `json:"actorPrefixSha256"`
	NativePrestateOriginal     []byte `json:"nativePrestateOriginal"`
	CheckpointManifestOriginal []byte `json:"checkpointManifestOriginal"`
	CheckpointSignature        []byte `json:"checkpointSignature"`
	ActorPrefixOriginal        []byte `json:"actorPrefixOriginal"`
	ObservedUnix               int64  `json:"observedUnix"`
	ExpiresUnix                int64  `json:"expiresUnix"`
}

type BI2XFeeActorCurrentPrefixItemV8 struct {
	DispatchNo      int64   `json:"dispatchNo"`
	ActorKind       string  `json:"actorKind"`
	OuterPlanSHA256 string  `json:"outerPlanSha256"`
	EventSHA256     string  `json:"eventSha256"`
	TerminalSHA256  *string `json:"terminalSha256"`
	ArchiveSHA256   *string `json:"archiveSha256"`
}

// Only an owned factual signed actor-aware read at its bounded current
// clock. No execution, actor/worker claim, physical registry fence, native
// transport authenticity, live admission, or original publication method.
type VerifiedBI2XFeeActorCurrentV8 struct {
	approval                          BI2XFeeActorCurrentApprovalV8
	approvalRaw, approvalSig, readRaw []byte
	verifiedAtUnix                    int64
}

func (v VerifiedBI2XFeeActorCurrentV8) currentAt(now int64) bool {
	return v.verifiedAtUnix > 0 && now >= v.verifiedAtUnix && now < v.approval.ExpiresUnix && len(v.approvalRaw) > 0 && len(v.approvalSig) == 64 && len(v.readRaw) > 0
}
func (v VerifiedBI2XFeeActorCurrentV8) Approval() (BI2XFeeActorCurrentApprovalV8, bool) {
	if !v.currentAt(time.Now().Unix()) {
		return BI2XFeeActorCurrentApprovalV8{}, false
	}
	return v.approval, true
}
func (v VerifiedBI2XFeeActorCurrentV8) Originals() (approvalRaw, approvalSig, readRaw []byte, expiresUnix int64, ok bool) {
	return v.originalsAt(time.Now().Unix())
}
func (v VerifiedBI2XFeeActorCurrentV8) originalsAt(now int64) ([]byte, []byte, []byte, int64, bool) {
	if !v.currentAt(now) {
		return nil, nil, nil, 0, false
	}
	return bytes.Clone(v.approvalRaw), bytes.Clone(v.approvalSig), bytes.Clone(v.readRaw), v.approval.ExpiresUnix, true
}

func ownBI2XFeeActorCurrentPinsV8(p BI2XFeeActorCurrentPinsV8) (BI2XFeeActorCurrentPinsV8, bool) {
	var z BI2XFeeActorCurrentPinsV8
	if !ownerModeIDsV3(p.ApprovalRef, p.ReleaseRef, p.Symbol, p.WriterID, p.CheckpointRef, p.NativeActorRole) || p.Symbol != bi2xAtomicSymbol || p.ReleaseEpoch < 1 || p.WriterGeneration < 1 || p.ApprovedUntilUnix < 1 || p.ApprovedUntilUnix > maxBI2XFeeBotUnixV1 || !ownerModeDigestsV3(p.ApprovalSHA256, p.LeaseSHA256) || len(p.OtherAuthorities) < 1 || len(p.OtherAuthorities) > 4096 || len(p.NativeActorRole) > 63 || !bi2xFeeBotRoleV1.MatchString(p.NativeActorRole) || p.NativeActorRole == BI2XFeeBotNativeOriginalReadRoleV1 || p.NativeActorRole == BI2XFeeActorCurrentReaderRoleV8 || p.WriterID == p.NativeActorRole || p.WriterID == BI2XFeeActorCurrentReaderRoleV8 || p.WriterID == BI2XFeeBotNativeOriginalReadRoleV1 {
		return z, false
	}
	p.OtherAuthorities = append([]OwnerFeeSignerPinV1(nil), p.OtherAuthorities...)
	roles := []*OwnerFeeSignerPinV1{&p.Observer, &p.Checkpoint}
	for j := range p.OtherAuthorities {
		roles = append(roles, &p.OtherAuthorities[j])
	}
	refs := map[string]bool{BI2XFeeActorCurrentReaderRoleV8: true, BI2XFeeBotNativeOriginalReadRoleV1: true, p.WriterID: true, p.NativeActorRole: true}
	keys := map[string]bool{}
	for _, r := range roles {
		if !feeSignerPinGoodV1(*r) || refs[r.Ref] || keys[ownerModeDigestV3(r.Key)] {
			return z, false
		}
		refs[r.Ref] = true
		keys[ownerModeDigestV3(r.Key)] = true
		r.Key = bytes.Clone(r.Key)
	}
	return p, true
}

// Match the actual complete Source's contiguous immutable ordered outbox,
// and the independently observer-signed actor classification. An OWNER
// must not claim BOT originals; every BOT must carry exact unique terminal
// and archive digests. This is not independently replaying those originals.
func matchBI2XFeeActorCurrentPrefixV8(raw []byte, source bi2xFeeNativeSourceV8, a BI2XFeeActorCurrentApprovalV8) bool {
	var entries []json.RawMessage
	if !rnDecodeV1(raw, &entries, bi2xFeeActorCurrentPrefixMaxV8) || len(entries) < 1 || len(entries) > 2048 || int64(len(entries)) != a.DispatchSequence || len(entries) != len(source.Outbox) {
		return false
	}
	seenOuters, seenEvents, seenTerminals, seenArchives := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	bots := 0
	for j, raw := range entries {
		var row BI2XFeeActorCurrentPrefixItemV8
		if !feeReadOutcomeObjectV1(raw, &row, strings.Fields("dispatchNo actorKind outerPlanSha256 eventSha256 terminalSha256 archiveSha256"), map[string]bool{"terminalSha256": true, "archiveSha256": true}) || row.DispatchNo != int64(j)+1 || !ownerModeDigestsV3(row.OuterPlanSHA256, row.EventSHA256) || seenOuters[row.OuterPlanSHA256] || seenEvents[row.EventSHA256] {
			return false
		}
		entry := source.Outbox[j]
		if row.DispatchNo != entry.DispatchNo || row.OuterPlanSHA256 != entry.OuterPlanSHA256 || row.EventSHA256 != entry.EventSHA256 {
			return false
		}
		seenOuters[row.OuterPlanSHA256], seenEvents[row.EventSHA256] = true, true
		switch row.ActorKind {
		case "OWNER":
			if row.TerminalSHA256 != nil || row.ArchiveSHA256 != nil {
				return false
			}
		case "BOT":
			if row.TerminalSHA256 == nil || row.ArchiveSHA256 == nil || !ownerModeDigestsV3(*row.TerminalSHA256, *row.ArchiveSHA256) || seenTerminals[*row.TerminalSHA256] || seenArchives[*row.ArchiveSHA256] {
				return false
			}
			seenTerminals[*row.TerminalSHA256], seenArchives[*row.ArchiveSHA256] = true, true
			bots++
		default:
			return false
		}
	}
	return bots > 0
}

// VerifyBI2XFeeActorCurrentOriginalV8 replays the independent approval and
// signed CP at the real wall clock and compares the exact raw native V8
// Source/Book and actor prefix. It neither contacts a source nor proves
// that its independently required physical registry fences remain current.
func VerifyBI2XFeeActorCurrentOriginalV8(p BI2XFeeActorCurrentPinsV8, approvalRaw, approvalSig, readRaw []byte) (VerifiedBI2XFeeActorCurrentV8, error) {
	v, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, approvalRaw, approvalSig, readRaw, time.Now().Unix())
	if e != nil || !v.currentAt(time.Now().Unix()) {
		return VerifiedBI2XFeeActorCurrentV8{}, ErrOwnerModeInvalidV3
	}
	return v, nil
}
func verifyBI2XFeeActorCurrentOriginalAtV8(p BI2XFeeActorCurrentPinsV8, approvalRaw, approvalSig, readRaw []byte, now int64) (VerifiedBI2XFeeActorCurrentV8, error) {
	fail := func() (VerifiedBI2XFeeActorCurrentV8, error) {
		return VerifiedBI2XFeeActorCurrentV8{}, ErrOwnerModeInvalidV3
	}
	if now < 1 || len(approvalRaw) == 0 || len(approvalRaw) > bi2xFeeActorCurrentApprovalMaxV8 || len(approvalSig) != 64 || len(readRaw) == 0 || len(readRaw) > bi2xFeeActorCurrentReadMaxV8 {
		return fail()
	}
	p, ok := ownBI2XFeeActorCurrentPinsV8(p)
	if !ok || p.ApprovedUntilUnix <= now {
		return fail()
	}
	approvalRaw, approvalSig, readRaw = bytes.Clone(approvalRaw), bytes.Clone(approvalSig), bytes.Clone(readRaw)
	var a BI2XFeeActorCurrentApprovalV8
	if ownerModeDigestV3(approvalRaw) != p.ApprovalSHA256 || !ownerModeDecodeV3(approvalRaw, &a, bi2xFeeActorCurrentApprovalMaxV8) || !feeVerifyV1(p.Observer, BI2XFeeActorCurrentDomainV8, approvalRaw, approvalSig) || a.Version != 1 || a.Kind != BI2XFeeActorCurrentApprovalKindV8 || a.Lane != BI2XFeeLaneV1 || a.CustodyLane != BI2XAtomicCustodyLaneV1 || a.ApprovalRef != p.ApprovalRef || a.ReaderRole != BI2XFeeActorCurrentReaderRoleV8 || a.ObserverRef != p.Observer.Ref || a.ObserverKeySHA256 != ownerModeDigestV3(p.Observer.Key) || a.ReleaseRef != p.ReleaseRef || a.ReleaseEpoch != p.ReleaseEpoch || a.Symbol != p.Symbol || a.WriterID != p.WriterID || a.WriterGeneration != p.WriterGeneration || a.LeaseSHA256 != p.LeaseSHA256 || a.CheckpointRef != p.CheckpointRef || a.CheckpointSignerRef != p.Checkpoint.Ref || a.CheckpointSignerKeySHA256 != ownerModeDigestV3(p.Checkpoint.Key) || !ownerModeDigestsV3(a.CheckpointManifestSHA256, a.CheckpointSignatureSHA256, a.SourceSHA256, a.BookSHA256, a.ActorPrefixSHA256) || a.DispatchSequence < 1 || a.DispatchSequence > 2048 || a.SourceSequence != a.DispatchSequence+1 || a.BookSequence != a.SourceSequence || a.ObservedUnix < 1 || a.ObservedUnix > now || a.ExpiresUnix <= now || a.ExpiresUnix > p.ApprovedUntilUnix {
		return fail()
	}
	var v BI2XFeeActorCurrentOriginalV8
	if !rnDecodeV1(readRaw, &v, bi2xFeeActorCurrentReadMaxV8) || !feeReadOutcomeObjectV1(readRaw, &v, strings.Fields("version kind lane custodyLane approvalRef approvalSha256 releaseRef releaseEpoch symbol writerId writerGeneration leaseSha256 checkpointRef sourceSequence bookSequence dispatchSequence sourceSha256 bookSha256 actorPrefixSha256 nativePrestateOriginal checkpointManifestOriginal checkpointSignature actorPrefixOriginal observedUnix expiresUnix"), nil) || v.Version != 1 || v.Kind != BI2XFeeActorCurrentOriginalKindV8 || v.Lane != a.Lane || v.CustodyLane != a.CustodyLane || v.ApprovalRef != a.ApprovalRef || v.ApprovalSHA256 != p.ApprovalSHA256 || v.ReleaseRef != a.ReleaseRef || v.ReleaseEpoch != a.ReleaseEpoch || v.Symbol != a.Symbol || v.WriterID != a.WriterID || v.WriterGeneration != a.WriterGeneration || v.LeaseSHA256 != a.LeaseSHA256 || v.CheckpointRef != a.CheckpointRef || v.SourceSequence != a.SourceSequence || v.BookSequence != a.BookSequence || v.DispatchSequence != a.DispatchSequence || v.SourceSHA256 != a.SourceSHA256 || v.BookSHA256 != a.BookSHA256 || v.ActorPrefixSHA256 != a.ActorPrefixSHA256 || v.ObservedUnix != a.ObservedUnix || v.ExpiresUnix != a.ExpiresUnix || !v8RawDigest(v.ActorPrefixOriginal, a.ActorPrefixSHA256, bi2xFeeActorCurrentPrefixMaxV8) || !v8RawDigest(v.CheckpointManifestOriginal, a.CheckpointManifestSHA256, 8192) || len(v.CheckpointSignature) != 64 || ownerModeDigestV3(v.CheckpointSignature) != a.CheckpointSignatureSHA256 {
		return fail()
	}
	var cp BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(v.CheckpointManifestOriginal, &cp, 8192) || !feeVerifyV1(p.Checkpoint, BI2XFeeCheckpointDomainV8, v.CheckpointManifestOriginal, v.CheckpointSignature) || cp.Version != 8 || cp.Lane != a.Lane || cp.CustodyLane != a.CustodyLane || cp.ReleaseRef != a.ReleaseRef || cp.ReleaseEpoch != a.ReleaseEpoch || cp.Symbol != a.Symbol || cp.WriterID != a.WriterID || cp.WriterGeneration != a.WriterGeneration || cp.CheckpointRef != a.CheckpointRef || cp.SourceSequence != a.SourceSequence || cp.BookSequence != a.BookSequence || cp.SourceSHA256 != a.SourceSHA256 || cp.BookSHA256 != a.BookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > a.ObservedUnix || cp.ExpiresUnix < a.ExpiresUnix || cp.ExpiresUnix > maxBI2XFeeBotUnixV1 {
		return fail()
	}
	native, e := DecodeBI2XFeeNativePrestateV8(v.NativePrestateOriginal, a.ReleaseRef, a.ReleaseEpoch, a.Symbol, a.WriterID, a.WriterGeneration)
	if e != nil || native.SourceSequence != a.SourceSequence || native.BookSequence != a.BookSequence || native.SourceSHA256 != a.SourceSHA256 || native.BookSHA256 != a.BookSHA256 {
		return fail()
	}
	img, ok := parseBI2XFeeNativeImagesV8(native.SourceBytes, native.BookBytes, cp)
	if !ok || !matchBI2XFeeActorCurrentPrefixV8(v.ActorPrefixOriginal, img.Source, a) {
		return fail()
	}
	return VerifiedBI2XFeeActorCurrentV8{approval: a, approvalRaw: approvalRaw, approvalSig: approvalSig, readRaw: readRaw, verifiedAtUnix: now}, nil
}
