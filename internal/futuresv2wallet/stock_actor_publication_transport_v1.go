package futuresv2wallet

import "bytes"

// Fixed private one-purpose roles. A decoded reply alone is not a
// capability to send; only the trusted concrete protected claim client
// may combine a fresh native result with its process-local one-use gate.
const StockActorPublicationClaimPathV1 = "/internal/v3/futures/atomic/publication/actor/claim"
const StockActorPublicationReceiptImportPathV1 = "/internal/v3/futures/atomic/publication/actor/receipt/import"
const StockActorPublicationGrantEpochHeaderV1 = "X-BitDx-Publisher-Epoch"
const StockActorPublicationGrantTokenHeaderV1 = "X-BitDx-Publisher-Token"
const StockActorPublicationRequestMaxV1 = 64 << 20
const StockActorPublicationClaimReplyMaxV1 = 32768
const StockActorPublicationReceiptReplyMaxV1 = 4096

type StockActorPublicationClaimRequestV1 struct {
	Symbol    string                                 `json:"symbol"`
	Admission StockActorPublicationAdmissionInputsV1 `json:"admission"`
}
type StockActorPublicationReceiptImportRequestV1 struct {
	Symbol    string                                 `json:"symbol"`
	Admission StockActorPublicationAdmissionInputsV1 `json:"admission"`
	Receipt   StockActorPublicationReceiptInputsV1   `json:"receipt"`
}

func stockActorPublicationRequestInputsBoundV1(i StockActorPublicationAdmissionInputsV1) bool {
	return len(i.ApprovalOriginal) > 0 && len(i.ApprovalOriginal) <= 8192 && len(i.ApprovalSignature) == 64 && len(i.NativeReviewOriginal) > 0 && len(i.NativeReviewOriginal) <= StockUnionPublicationReviewMaxV1 && len(i.IndependentOriginalProof) > 0 && len(i.IndependentOriginalProof) <= StockPublicationPreflightProofMaxV1 && len(i.KeyOriginal) > 0 && len(i.KeyOriginal) <= StockActorPublicationKeyMaxV1
}
func DecodeStockActorPublicationClaimRequestV1(raw []byte) (StockActorPublicationClaimRequestV1, error) {
	var q StockActorPublicationClaimRequestV1
	if len(raw) == 0 || len(raw) > StockActorPublicationRequestMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &q, StockActorPublicationRequestMaxV1) || !ownerModeStockV3(q.Symbol) || !stockActorPublicationRequestInputsBoundV1(q.Admission) {
		return StockActorPublicationClaimRequestV1{}, ErrStockActorPublicationV1
	}
	return q, nil
}
func DecodeStockActorPublicationReceiptImportRequestV1(raw []byte) (StockActorPublicationReceiptImportRequestV1, error) {
	var q StockActorPublicationReceiptImportRequestV1
	if len(raw) == 0 || len(raw) > StockActorPublicationRequestMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &q, StockActorPublicationRequestMaxV1) || !ownerModeStockV3(q.Symbol) || !stockActorPublicationRequestInputsBoundV1(q.Admission) || len(q.Receipt.ReceiptOriginal) == 0 || len(q.Receipt.ReceiptOriginal) > 8192 || len(q.Receipt.ReceiptSignature) != 64 || len(q.Receipt.ReadbackProofOriginal) == 0 || len(q.Receipt.ReadbackProofOriginal) > StockActorPublicationReadbackProofMaxV1 {
		return StockActorPublicationReceiptImportRequestV1{}, ErrStockActorPublicationV1
	}
	return q, nil
}
