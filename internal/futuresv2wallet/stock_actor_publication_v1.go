package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

const StockActorPublicationLaneV1 = "STOCK_ZERO_V3"
const StockActorPublicationAdmissionDomainV1 = "BITDX_FUTURES_V3_STOCK_ACTOR_PUBLICATION_ADMISSION_V1\n"
const StockActorPublicationReceiptDomainV1 = "BITDX_FUTURES_V3_STOCK_ACTOR_PUBLICATION_RECEIPT_V1\n"
const StockActorPublicationAdmissionRoleV1 = "STOCK_V3_ACTOR_PUBLICATION_ADMISSION_V1"
const StockActorPublicationReadbackRoleV1 = "STOCK_V3_ACTOR_BROKER_READBACK_V1"
const StockActorPublicationReceiptRoleV1 = "STOCK_V3_ACTOR_RECEIPT_VERIFIER_V1"
const StockActorPublicationPublisherRoleV1 = "bitdx_futures_v2_atomic_publication_caller"
const StockActorPublicationReceiptImporterRoleV1 = "bitdx_futures_v2_atomic_stock_publication_receipt_importer"
const StockActorPublicationTopicPrefixV1 = "bitdx-v2-execution-stock-v3-actor-"
const StockActorPublicationKeyMaxV1 = 2048
const StockActorPublicationReadbackProofMaxV1 = 1 << 20

var ErrStockActorPublicationV1 = errors.New("invalid independently authorized stock actor publication evidence")

// Exact canonical broker key. Value is original native immutable event
// bytes, never a legacy per-effect trade/candidate/command conversion.
type StockActorPublicationKeyV1 struct {
	Version       int    `json:"version"`
	Lane          string `json:"lane"`
	ReleaseRef    string `json:"releaseRef"`
	ReleaseEpoch  int64  `json:"releaseEpoch"`
	Symbol        string `json:"symbol"`
	DispatchNo    int64  `json:"dispatchNo"`
	Actor         string `json:"actor"`
	ItemRef       string `json:"itemRef"`
	NativeTxID    string `json:"nativeTxID"`
	PlanSHA256    string `json:"planSha256"`
	OutcomeSHA256 string `json:"outcomeSha256"`
	EventSHA256   string `json:"eventSha256"`
}

func (k StockActorPublicationKeyV1) Valid() bool {
	return k.Version == 1 && k.Lane == StockActorPublicationLaneV1 && ownerModeIDsV3(k.ReleaseRef, k.Symbol, k.ItemRef) && ownerModeStockV3(k.Symbol) && k.ReleaseEpoch > 0 && k.DispatchNo > 0 && k.DispatchNo <= 2048 && stockPublicationKnownActorV1(k.Actor) && historicReviewTxV1(k.NativeTxID) && ownerModeDigestsV3(k.PlanSHA256, k.OutcomeSHA256, k.EventSHA256)
}
func EncodeStockActorPublicationKeyV1(k StockActorPublicationKeyV1) ([]byte, error) {
	if !k.Valid() {
		return nil, ErrStockActorPublicationV1
	}
	raw, e := json.Marshal(k)
	if e != nil || len(raw) > StockActorPublicationKeyMaxV1 {
		return nil, ErrStockActorPublicationV1
	}
	return raw, nil
}
func DecodeStockActorPublicationKeyV1(raw []byte) (StockActorPublicationKeyV1, error) {
	var k StockActorPublicationKeyV1
	if len(raw) == 0 || len(raw) > StockActorPublicationKeyMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &k, StockActorPublicationKeyMaxV1) || !k.Valid() {
		return StockActorPublicationKeyV1{}, ErrStockActorPublicationV1
	}
	return k, nil
}

type StockActorPublicationHeaderV1 struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func StockActorPublicationHeadersV1(key []byte, destination string) ([]StockActorPublicationHeaderV1, []byte, error) {
	if len(key) == 0 || len(key) > StockActorPublicationKeyMaxV1 {
		return nil, nil, ErrStockActorPublicationV1
	}
	key = bytes.Clone(key)
	k, e := DecodeStockActorPublicationKeyV1(key)
	if e != nil || !ownerModeIDsV3(destination) {
		return nil, nil, ErrStockActorPublicationV1
	}
	headers := []StockActorPublicationHeaderV1{{"bitdx-stock-actor-key-sha256", ownerModeDigestV3(key)}, {"bitdx-event-sha256", k.EventSHA256}, {"bitdx-recipient", destination}, {"bitdx-dispatch", strconv.FormatInt(k.DispatchNo, 10)}}
	original, e := json.Marshal(headers)
	if e != nil {
		return nil, nil, ErrStockActorPublicationV1
	}
	return headers, original, nil
}
func stockActorTopicV1(s string) bool {
	if !strings.HasPrefix(s, StockActorPublicationTopicPrefixV1) || len(s) <= len(StockActorPublicationTopicPrefixV1) || len(s) > 100 {
		return false
	}
	suffix := s[len(StockActorPublicationTopicPrefixV1):]
	if !((suffix[0] >= 'a' && suffix[0] <= 'z') || (suffix[0] >= '0' && suffix[0] <= '9')) {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Existing raw review is a required independently authenticated original
// and current evidence input. It is NOT publication permission. External
// approval is a distinct signature, not a caller-supplied digest.
type StockActorPublicationAdmissionV1 struct {
	Version                        int                         `json:"version"`
	Role                           string                      `json:"role"`
	SignerRef                      string                      `json:"signerRef"`
	ApprovalRef                    string                      `json:"approvalRef"`
	Purpose                        string                      `json:"purpose"`
	ClaimApprovalRef               string                      `json:"claimApprovalRef"`
	AttemptRef                     string                      `json:"attemptRef"`
	ReviewApprovalRef              string                      `json:"reviewApprovalRef"`
	ReviewApprovalSHA256           string                      `json:"reviewApprovalSha256"`
	ReviewSHA256                   string                      `json:"reviewSha256"`
	IndependentOriginalProofSHA256 string                      `json:"independentOriginalProofSha256"`
	ReceiptEvidenceSHA256          string                      `json:"receiptEvidenceSha256"`
	ReadbackProofSHA256            string                      `json:"readbackProofSha256"`
	KeySHA256                      string                      `json:"keySha256"`
	HeadersSHA256                  string                      `json:"headersSha256"`
	Head                           ConditionalProtectionHeadV1 `json:"head"`
	GrantEpoch                     int64                       `json:"grantEpoch"`
	GrantSHA256                    string                      `json:"grantSha256"`
	Destination                    string                      `json:"destination"`
	PreviousDispatch               int64                       `json:"previousDispatch"`
	PreviousEventSHA256            string                      `json:"previousEventSha256"`
	PreviousReceiptSHA256          string                      `json:"previousReceiptSha256"`
	ProducerRef                    string                      `json:"producerRef"`
	ReceiptVerifierRef             string                      `json:"receiptVerifierRef"`
	ReceiptVerifierKeySHA256       string                      `json:"receiptVerifierKeySha256"`
	ClusterID                      string                      `json:"clusterId"`
	Topic                          string                      `json:"topic"`
	Partition                      int                         `json:"partition"`
	IssuedUnix                     int64                       `json:"issuedUnix"`
	ExpiresUnix                    int64                       `json:"expiresUnix"`
}
type StockActorPublicationAdmissionPinV1 struct {
	Review          StockUnionPublicationReviewPinV1 `json:"review"`
	Expected        StockActorPublicationAdmissionV1 `json:"expected"`
	AdmissionSigner OwnerFeeSignerPinV1              `json:"admissionSigner"`
	ReceiptVerifier OwnerFeeSignerPinV1              `json:"receiptVerifier"`
}

// Return owned actual pins, no created credential or authority.
func OwnStockActorPublicationAdmissionPinV1(p StockActorPublicationAdmissionPinV1) (StockActorPublicationAdmissionPinV1, bool) {
	z := StockActorPublicationAdmissionPinV1{}
	a := p.Expected
	q, ok := OwnStockUnionPublicationReviewPinV1(p.Review)
	if !ok || len(p.AdmissionSigner.Key) != 32 || len(p.ReceiptVerifier.Key) != 32 {
		return z, false
	}
	p.Review = q
	p.AdmissionSigner.Key = bytes.Clone(p.AdmissionSigner.Key)
	p.ReceiptVerifier.Key = bytes.Clone(p.ReceiptVerifier.Key)
	if !feeSignerPinGoodV1(p.AdmissionSigner) || !feeSignerPinGoodV1(p.ReceiptVerifier) || a.Version != 1 || a.Role != StockActorPublicationAdmissionRoleV1 || a.SignerRef != p.AdmissionSigner.Ref || a.ReceiptVerifierRef != p.ReceiptVerifier.Ref || a.ReceiptVerifierKeySHA256 != ownerModeDigestV3(p.ReceiptVerifier.Key) ||
		!ownerModeIDsV3(a.ApprovalRef, a.AttemptRef, a.ProducerRef, a.ClusterID) || !stockActorTopicV1(a.Topic) || a.Partition != 0 || a.IssuedUnix < 1 || a.ExpiresUnix <= a.IssuedUnix || a.ExpiresUnix > q.ExpiresUnix || a.ExpiresUnix > 999999999999 ||
		a.ReviewApprovalRef != q.ReadApprovalRef || a.ReviewApprovalSHA256 != q.ReadApprovalSHA256 || a.Head != q.Head || a.GrantEpoch != q.GrantEpoch || a.GrantSHA256 != q.GrantSHA256 || a.Destination != q.Destination || a.PreviousDispatch != q.PreviousDispatch || a.PreviousEventSHA256 != q.PreviousEventSHA256 || a.ApprovalRef == q.ReadApprovalRef || a.ProducerRef == a.Head.WriterID || a.ProducerRef == q.CurrentCheckpointSigner.Ref || a.ProducerRef == q.ReadApprovalSignerRef || a.ReceiptVerifierRef == a.Head.WriterID || a.SignerRef == a.Head.WriterID ||
		!ownerModeDigestsV3(a.ReviewSHA256, a.IndependentOriginalProofSHA256, a.KeySHA256, a.HeadersSHA256) || a.ReviewSHA256 == a.IndependentOriginalProofSHA256 {
		return z, false
	}
	if a.Purpose == "CLAIM" {
		if a.ClaimApprovalRef != "" || a.ReceiptEvidenceSHA256 != "" || a.ReadbackProofSHA256 != "" {
			return z, false
		}
	} else if a.Purpose == "RECEIPT" {
		if !ownerModeIDsV3(a.ClaimApprovalRef) || a.ClaimApprovalRef == a.ApprovalRef || !ownerModeDigestsV3(a.ReceiptEvidenceSHA256, a.ReadbackProofSHA256) || a.ReceiptEvidenceSHA256 == a.ReadbackProofSHA256 || a.IndependentOriginalProofSHA256 == a.ReadbackProofSHA256 {
			return z, false
		}
	} else {
		return z, false
	}
	if (a.PreviousDispatch == 0 && a.PreviousReceiptSHA256 != "") || (a.PreviousDispatch > 0 && !ownerModeDigestsV3(a.PreviousReceiptSHA256)) {
		return z, false
	}
	for _, v := range []OwnerFeeSignerPinV1{p.AdmissionSigner, p.ReceiptVerifier} {
		if v.Ref == a.ProducerRef || v.Ref == q.ReadApprovalSignerRef || v.Ref == q.CurrentCheckpointSigner.Ref || ownerModeDigestV3(v.Key) == q.ReadApprovalKeySHA256 || bytes.Equal(v.Key, q.CurrentCheckpointSigner.Key) {
			return z, false
		}
	}
	if p.AdmissionSigner.Ref == p.ReceiptVerifier.Ref || bytes.Equal(p.AdmissionSigner.Key, p.ReceiptVerifier.Key) {
		return z, false
	}
	return p, true
}

type StockActorPublicationAdmissionInputsV1 struct {
	ApprovalOriginal         []byte `json:"approvalOriginal"`
	ApprovalSignature        []byte `json:"approvalSignature"`
	NativeReviewOriginal     []byte `json:"nativeReviewOriginal"`
	IndependentOriginalProof []byte `json:"independentOriginalProof"`
	KeyOriginal              []byte `json:"keyOriginal"`
}

// Opaque checked admission. A review or attacker-chosen digest cannot
// construct this result. Its exact signed scope still requires actual
// native claim/import under independent current role and grant.
type StockActorPublicationVerifiedAdmissionV1 struct {
	a                                        StockActorPublicationAdmissionV1
	key, headers, event, approval, signature []byte
	approvalKeyDigest, reviewSHA             string
}

func (v StockActorPublicationVerifiedAdmissionV1) Manifest() (StockActorPublicationAdmissionV1, bool) {
	return v.a, len(v.key) > 0 && len(v.approval) > 0
}
func (v StockActorPublicationVerifiedAdmissionV1) Originals() (key, headers, event, approval, sig []byte, approvalKeySHA string, ok bool) {
	if len(v.key) == 0 || len(v.approval) == 0 {
		return nil, nil, nil, nil, nil, "", false
	}
	return bytes.Clone(v.key), bytes.Clone(v.headers), bytes.Clone(v.event), bytes.Clone(v.approval), bytes.Clone(v.signature), v.approvalKeyDigest, true
}
func VerifyStockActorPublicationAdmissionV1(p StockActorPublicationAdmissionPinV1, in StockActorPublicationAdmissionInputsV1, now int64) (StockActorPublicationVerifiedAdmissionV1, error) {
	z := StockActorPublicationVerifiedAdmissionV1{}
	p, ok := OwnStockActorPublicationAdmissionPinV1(p)
	a := p.Expected
	if !ok || now < a.IssuedUnix || now >= a.ExpiresUnix || len(in.ApprovalOriginal) == 0 || len(in.ApprovalOriginal) > 8192 || len(in.ApprovalSignature) != 64 || len(in.NativeReviewOriginal) == 0 || len(in.NativeReviewOriginal) > StockUnionPublicationReviewMaxV1 || len(in.IndependentOriginalProof) == 0 || len(in.IndependentOriginalProof) > StockPublicationPreflightProofMaxV1 || len(in.KeyOriginal) == 0 || len(in.KeyOriginal) > StockActorPublicationKeyMaxV1 {
		return z, ErrStockActorPublicationV1
	}
	in.ApprovalOriginal, in.ApprovalSignature, in.NativeReviewOriginal, in.IndependentOriginalProof, in.KeyOriginal = bytes.Clone(in.ApprovalOriginal), bytes.Clone(in.ApprovalSignature), bytes.Clone(in.NativeReviewOriginal), bytes.Clone(in.IndependentOriginalProof), bytes.Clone(in.KeyOriginal)
	var m StockActorPublicationAdmissionV1
	if !ownerModeDecodeV3(in.ApprovalOriginal, &m, 8192) || m != a || !feeVerifyV1(p.AdmissionSigner, StockActorPublicationAdmissionDomainV1, in.ApprovalOriginal, in.ApprovalSignature) || ownerModeDigestV3(in.NativeReviewOriginal) != a.ReviewSHA256 || ownerModeDigestV3(in.IndependentOriginalProof) != a.IndependentOriginalProofSHA256 || ownerModeDigestV3(in.KeyOriginal) != a.KeySHA256 {
		return z, ErrStockActorPublicationV1
	}
	r, e := DecodeStockUnionPublicationReviewV1(in.NativeReviewOriginal, p.Review, now)
	k, e2 := DecodeStockActorPublicationKeyV1(in.KeyOriginal)
	_, headers, e3 := StockActorPublicationHeadersV1(in.KeyOriginal, a.Destination)
	if e != nil || e2 != nil || e3 != nil || ownerModeDigestV3(headers) != a.HeadersSHA256 || k != (StockActorPublicationKeyV1{1, StockActorPublicationLaneV1, r.Head.ReleaseRef, r.Head.ReleaseEpoch, r.Head.Symbol, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256}) || !r.ReviewOnly || r.PublicationAuthorized {
		return z, ErrStockActorPublicationV1
	}
	return StockActorPublicationVerifiedAdmissionV1{a, in.KeyOriginal, headers, bytes.Clone(r.EventOriginal), in.ApprovalOriginal, in.ApprovalSignature, ownerModeDigestV3(p.AdmissionSigner.Key), a.ReviewSHA256}, nil
}

// Receipt verifier signs the exact independently observed broker key/value
// and headers, producer reference, scope, locator and raw readback proof.
type StockActorPublicationReceiptV1 struct {
	Version                        int    `json:"version"`
	Role                           string `json:"role"`
	SignerRef                      string `json:"signerRef"`
	PublicationApprovalRef         string `json:"publicationApprovalRef"`
	AttemptRef                     string `json:"attemptRef"`
	ReceiptApprovalRef             string `json:"receiptApprovalRef"`
	GrantEpoch                     int64  `json:"grantEpoch"`
	GrantSHA256                    string `json:"grantSha256"`
	Destination                    string `json:"destination"`
	KeySHA256                      string `json:"keySha256"`
	EventSHA256                    string `json:"eventSha256"`
	ProducerRef                    string `json:"producerRef"`
	ClusterID                      string `json:"clusterId"`
	Topic                          string `json:"topic"`
	Partition                      int    `json:"partition"`
	Offset                         int64  `json:"offset"`
	BrokerRecordKeySHA256          string `json:"brokerRecordKeySha256"`
	BrokerRecordValueSHA256        string `json:"brokerRecordValueSha256"`
	BrokerRecordHeadersSHA256      string `json:"brokerRecordHeadersSha256"`
	IndependentReadbackProofSHA256 string `json:"independentReadbackProofSha256"`
	ObservedUnix                   int64  `json:"observedUnix"`
	ExpiresUnix                    int64  `json:"expiresUnix"`
}

// Dedicated independent observer's exact durable authenticated broker
// observation. The receipt signature covers the original canonical bytes'
// digest. Neither the producer nor a broker send acknowledgment can mint it.
type StockActorPublicationReadbackProofV1 struct {
	Version                int    `json:"version"`
	Role                   string `json:"role"`
	VerifierRef            string `json:"verifierRef"`
	ReceiptApprovalRef     string `json:"receiptApprovalRef"`
	PublicationApprovalRef string `json:"publicationApprovalRef"`
	AttemptRef             string `json:"attemptRef"`
	GrantEpoch             int64  `json:"grantEpoch"`
	GrantSHA256            string `json:"grantSha256"`
	Destination            string `json:"destination"`
	ProducerRef            string `json:"producerRef"`
	ClusterID              string `json:"clusterId"`
	Topic                  string `json:"topic"`
	Partition              int    `json:"partition"`
	Offset                 int64  `json:"offset"`
	KeyOriginal            []byte `json:"keyOriginal"`
	EventOriginal          []byte `json:"eventOriginal"`
	HeadersOriginal        []byte `json:"headersOriginal"`
	ObservedUnix           int64  `json:"observedUnix"`
	StoreObservationRef    string `json:"storeObservationRef"`
}

func VerifyStockActorPublicationReadbackProofV1(raw []byte, ad StockActorPublicationVerifiedAdmissionV1, r StockActorPublicationReceiptV1) (StockActorPublicationReadbackProofV1, error) {
	var x StockActorPublicationReadbackProofV1
	a, ok := ad.Manifest()
	if len(raw) == 0 || len(raw) > StockActorPublicationReadbackProofMaxV1 {
		return x, ErrStockActorPublicationV1
	}
	raw = bytes.Clone(raw)
	if !ok || a.Purpose != "RECEIPT" || !ownerModeDecodeV3(raw, &x, StockActorPublicationReadbackProofMaxV1) || x.Version != 1 || x.Role != StockActorPublicationReadbackRoleV1 || x.VerifierRef != r.SignerRef || x.ReceiptApprovalRef != a.ApprovalRef || x.PublicationApprovalRef != a.ClaimApprovalRef || x.AttemptRef != a.AttemptRef || x.GrantEpoch != a.GrantEpoch || x.GrantSHA256 != a.GrantSHA256 || x.Destination != a.Destination || x.ProducerRef != a.ProducerRef || x.ClusterID != a.ClusterID || x.Topic != a.Topic || x.Partition != a.Partition || x.Offset != r.Offset || x.ObservedUnix != r.ObservedUnix || !ownerModeIDsV3(x.StoreObservationRef) || !bytes.Equal(x.KeyOriginal, ad.key) || !bytes.Equal(x.EventOriginal, ad.event) || !bytes.Equal(x.HeadersOriginal, ad.headers) || ownerModeDigestV3(raw) != r.IndependentReadbackProofSHA256 || r.IndependentReadbackProofSHA256 != a.ReadbackProofSHA256 {
		return StockActorPublicationReadbackProofV1{}, ErrStockActorPublicationV1
	}
	return x, nil
}

type StockActorPublicationReceiptInputsV1 struct {
	ReceiptOriginal       []byte `json:"receiptOriginal"`
	ReceiptSignature      []byte `json:"receiptSignature"`
	ReadbackProofOriginal []byte `json:"readbackProofOriginal"`
}
type StockActorPublicationVerifiedReceiptV1 struct {
	r                   StockActorPublicationReceiptV1
	raw, sig, proof     []byte
	evidence, keyDigest string
}

func (v StockActorPublicationVerifiedReceiptV1) Manifest() (StockActorPublicationReceiptV1, bool) {
	return v.r, len(v.raw) > 0 && v.evidence != ""
}
func (v StockActorPublicationVerifiedReceiptV1) Originals() (raw, sig, proof []byte, evidence, keySHA string, ok bool) {
	if len(v.raw) == 0 || v.evidence == "" {
		return nil, nil, nil, "", "", false
	}
	return bytes.Clone(v.raw), bytes.Clone(v.sig), bytes.Clone(v.proof), v.evidence, v.keyDigest, true
}
func VerifyStockActorPublicationReceiptV1(p StockActorPublicationAdmissionPinV1, ad StockActorPublicationVerifiedAdmissionV1, in StockActorPublicationReceiptInputsV1, now int64) (StockActorPublicationVerifiedReceiptV1, error) {
	z := StockActorPublicationVerifiedReceiptV1{}
	p, ok := OwnStockActorPublicationAdmissionPinV1(p)
	a, good := ad.Manifest()
	if !ok || !good || a != p.Expected || a.Purpose != "RECEIPT" || now < a.IssuedUnix || now >= a.ExpiresUnix || ad.approvalKeyDigest != ownerModeDigestV3(p.AdmissionSigner.Key) || len(in.ReceiptOriginal) == 0 || len(in.ReceiptOriginal) > 8192 || len(in.ReceiptSignature) != 64 || len(in.ReadbackProofOriginal) == 0 || len(in.ReadbackProofOriginal) > StockActorPublicationReadbackProofMaxV1 {
		return z, ErrStockActorPublicationV1
	}
	in.ReceiptOriginal, in.ReceiptSignature, in.ReadbackProofOriginal = bytes.Clone(in.ReceiptOriginal), bytes.Clone(in.ReceiptSignature), bytes.Clone(in.ReadbackProofOriginal)
	k, e := DecodeStockActorPublicationKeyV1(ad.key)
	var r StockActorPublicationReceiptV1
	if e != nil || !ownerModeDecodeV3(in.ReceiptOriginal, &r, 8192) || !feeVerifyV1(p.ReceiptVerifier, StockActorPublicationReceiptDomainV1, in.ReceiptOriginal, in.ReceiptSignature) || r.Version != 1 || r.Role != StockActorPublicationReceiptRoleV1 || r.SignerRef != a.ReceiptVerifierRef || r.PublicationApprovalRef != a.ClaimApprovalRef || r.AttemptRef != a.AttemptRef || r.ReceiptApprovalRef != a.ApprovalRef || r.GrantEpoch != a.GrantEpoch || r.GrantSHA256 != a.GrantSHA256 || r.Destination != a.Destination || r.KeySHA256 != a.KeySHA256 || r.EventSHA256 != k.EventSHA256 || r.ProducerRef != a.ProducerRef || r.ClusterID != a.ClusterID || r.Topic != a.Topic || r.Partition != a.Partition || r.Offset < 0 || r.Offset > 999999999999999999 || r.BrokerRecordKeySHA256 != a.KeySHA256 || r.BrokerRecordValueSHA256 != k.EventSHA256 || r.BrokerRecordHeadersSHA256 != a.HeadersSHA256 || r.IndependentReadbackProofSHA256 != ownerModeDigestV3(in.ReadbackProofOriginal) || r.ObservedUnix < 1 || r.ObservedUnix > a.IssuedUnix || r.ObservedUnix > now || r.ExpiresUnix <= now || r.ExpiresUnix > a.ExpiresUnix {
		return z, ErrStockActorPublicationV1
	}
	if _, e = VerifyStockActorPublicationReadbackProofV1(in.ReadbackProofOriginal, ad, r); e != nil {
		return z, ErrStockActorPublicationV1
	}
	evidence := ownerModeDigestV3(append(append([]byte(StockActorPublicationReceiptDomainV1), in.ReceiptOriginal...), in.ReceiptSignature...))
	if evidence != a.ReceiptEvidenceSHA256 || r.IndependentReadbackProofSHA256 != a.ReadbackProofSHA256 {
		return z, ErrStockActorPublicationV1
	}
	return StockActorPublicationVerifiedReceiptV1{r, in.ReceiptOriginal, in.ReceiptSignature, in.ReadbackProofOriginal, evidence, ownerModeDigestV3(p.ReceiptVerifier.Key)}, nil
}

// Exact native reply. Decoding alone is NOT transport authentication or
// permission to send. A private trusted role client must bind the fresh
// reply to its single native transaction and prevent resend on uncertainty.
type StockActorPublicationClaimV1 struct {
	Version                int    `json:"version"`
	Status                 string `json:"status"`
	AttemptRef             string `json:"attemptRef"`
	PublicationApprovalRef string `json:"publicationApprovalRef"`
	ClaimNativeTxID        string `json:"claimNativeTxID"`
	ClaimedUnix            int64  `json:"claimedUnix"`
	KeyOriginal            []byte `json:"keyOriginal"`
	HeadersOriginal        []byte `json:"headersOriginal"`
	EventOriginal          []byte `json:"eventOriginal"`
	ReviewSHA256           string `json:"reviewSha256"`
	GrantEpoch             int64  `json:"grantEpoch"`
	GrantSHA256            string `json:"grantSha256"`
	PreviousDispatch       int64  `json:"previousDispatch"`
	PreviousEventSHA256    string `json:"previousEventSha256"`
	PreviousReceiptSHA256  string `json:"previousReceiptSha256"`
	ExpiresUnix            int64  `json:"expiresUnix"`
}

func DecodeStockActorPublicationClaimV1(raw []byte, ad StockActorPublicationVerifiedAdmissionV1, now int64) (StockActorPublicationClaimV1, error) {
	var r StockActorPublicationClaimV1
	a, ok := ad.Manifest()
	if !ok || a.Purpose != "CLAIM" || now < a.IssuedUnix || now >= a.ExpiresUnix || len(raw) == 0 || len(raw) > 32768 || !rnDecodeV1(bytes.Clone(raw), &r, 32768) || r.Version != 1 || (r.Status != "CLAIMED" && r.Status != "RECONCILE_ONLY") || r.AttemptRef != a.AttemptRef || r.PublicationApprovalRef != a.ApprovalRef || !historicReviewTxV1(r.ClaimNativeTxID) || r.ClaimedUnix < a.IssuedUnix || r.ClaimedUnix > now || r.ClaimedUnix >= a.ExpiresUnix || !bytes.Equal(r.KeyOriginal, ad.key) || !bytes.Equal(r.HeadersOriginal, ad.headers) || !bytes.Equal(r.EventOriginal, ad.event) || r.ReviewSHA256 != a.ReviewSHA256 || r.GrantEpoch != a.GrantEpoch || r.GrantSHA256 != a.GrantSHA256 || r.PreviousDispatch != a.PreviousDispatch || r.PreviousEventSHA256 != a.PreviousEventSHA256 || r.PreviousReceiptSHA256 != a.PreviousReceiptSHA256 || r.ExpiresUnix != a.ExpiresUnix {
		return StockActorPublicationClaimV1{}, ErrStockActorPublicationV1
	}
	return r, nil
}

type StockActorPublicationAckV1 struct {
	Version                int    `json:"version"`
	Status                 string `json:"status"`
	AttemptRef             string `json:"attemptRef"`
	PublicationApprovalRef string `json:"publicationApprovalRef"`
	ReceiptApprovalRef     string `json:"receiptApprovalRef"`
	DispatchNo             int64  `json:"dispatchNo"`
	KeySHA256              string `json:"keySha256"`
	EventSHA256            string `json:"eventSha256"`
	ReceiptEvidenceSHA256  string `json:"receiptEvidenceSha256"`
	AckNativeTxID          string `json:"ackNativeTxID"`
}

func DecodeStockActorPublicationAckV1(raw []byte, ad StockActorPublicationVerifiedAdmissionV1, receipt StockActorPublicationVerifiedReceiptV1, now int64) (StockActorPublicationAckV1, error) {
	var r StockActorPublicationAckV1
	a, ok := ad.Manifest()
	e, good := receipt.Manifest()
	if !ok || !good || a.Purpose != "RECEIPT" || e.ReceiptApprovalRef != a.ApprovalRef || e.PublicationApprovalRef != a.ClaimApprovalRef || e.AttemptRef != a.AttemptRef || e.GrantEpoch != a.GrantEpoch || e.GrantSHA256 != a.GrantSHA256 || e.KeySHA256 != a.KeySHA256 || receipt.keyDigest != a.ReceiptVerifierKeySHA256 || receipt.evidence != a.ReceiptEvidenceSHA256 || e.IndependentReadbackProofSHA256 != a.ReadbackProofSHA256 || now < a.IssuedUnix || now >= a.ExpiresUnix || now >= e.ExpiresUnix || len(raw) == 0 || len(raw) > 4096 || !rnDecodeV1(bytes.Clone(raw), &r, 4096) || r.Version != 1 || (r.Status != "ACK_RECORDED" && r.Status != "ACK_REPLAYED") || r.AttemptRef != a.AttemptRef || r.PublicationApprovalRef != a.ClaimApprovalRef || r.ReceiptApprovalRef != a.ApprovalRef || r.DispatchNo != a.PreviousDispatch+1 || r.KeySHA256 != a.KeySHA256 || r.EventSHA256 != e.EventSHA256 || r.ReceiptEvidenceSHA256 != receipt.evidence || !historicReviewTxV1(r.AckNativeTxID) {
		return StockActorPublicationAckV1{}, ErrStockActorPublicationV1
	}
	return r, nil
}
