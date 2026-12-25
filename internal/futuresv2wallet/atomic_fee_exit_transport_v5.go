package futuresv2wallet

// Separate fee-aware V5 native exit transport. CANCEL carries no execution
// fee proof; CLOSE uses an independently approved current recipient proof.
const (
	AtomicFeeV5ExitPath                  = "/internal/v5/futures/fee/atomic/exit"
	AtomicFeeV5ExitOriginalPath          = "/internal/v5/futures/fee/atomic/exit/original"
	AtomicFeeV5ExitObservationPath       = "/internal/v5/futures/fee/atomic/exit/observation"
	AtomicFeeV5IndependentExitSignerPath = "/internal/v5/futures/fee/recovery/exit/sign"
)

type AtomicFeeV5ExitRequest struct {
	Symbol                    string `json:"symbol"`
	Plan                      []byte `json:"plan"`
	InnerFirstSignature       []byte `json:"innerFirstSignature"`
	InnerSecondSignature      []byte `json:"innerSecondSignature"`
	InnerPolicySignature      []byte `json:"innerPolicySignature"`
	InnerClearingSignature    []byte `json:"innerClearingSignature"`
	InnerMatchSignature       []byte `json:"innerMatchSignature"`
	CheckpointManifest        []byte `json:"checkpointManifest"`
	CheckpointSignature       []byte `json:"checkpointSignature"`
	OuterFirstSignature       []byte `json:"outerFirstSignature"`
	OuterSecondSignature      []byte `json:"outerSecondSignature"`
	OuterPolicySignature      []byte `json:"outerPolicySignature"`
	OuterClearingSignature    []byte `json:"outerClearingSignature"`
	OuterMatchSignature       []byte `json:"outerMatchSignature"`
	FirstTermsSignature       []byte `json:"firstTermsSignature"`
	SecondTermsSignature      []byte `json:"secondTermsSignature"`
	CurrentRecipientProof     []byte `json:"currentRecipientProof"`
	CurrentRecipientSignature []byte `json:"currentRecipientSignature"`
}
type AtomicFeeV5ExitOriginalRequest struct {
	Symbol     string `json:"symbol"`
	PlanSHA256 string `json:"planSha256"`
}
type AtomicFeeV5ExitObservationRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}
type AtomicFeeV5IndependentExitSignRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	Reader                     []byte `json:"reader"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	WriterLeaseSHA256          string `json:"writerLeaseSha256"`
	OriginalLeaseSHA256        string `json:"originalLeaseSha256"`
}
type AtomicFeeV5IndependentExitSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicFeeV5SignedExitObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
