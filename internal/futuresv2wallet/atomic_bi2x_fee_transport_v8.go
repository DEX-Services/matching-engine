package futuresv2wallet

// Distinct V8 protected wire. Each route is mounted only by its dedicated
// exclusive role; no stock/V4 or legacy route aliases.
const (
	AtomicBI2XFeeV8OpenPath              = "/internal/v8/futures/bi2x/fee/atomic/open"
	AtomicBI2XFeeV8ExitPath              = "/internal/v8/futures/bi2x/fee/atomic/exit"
	AtomicBI2XFeeV8OriginalPath          = "/internal/v8/futures/bi2x/fee/atomic/original"
	AtomicBI2XFeeV8ObservationPath       = "/internal/v8/futures/bi2x/fee/atomic/observation"
	AtomicBI2XFeeV8PrestatePath          = "/internal/v8/futures/bi2x/fee/atomic/prestate"
	AtomicBI2XFeeV8IndependentSignerPath = "/internal/v8/futures/bi2x/fee/recovery/sign"
	AtomicBI2XFeeV8RequestMax            = 2 << 20
	AtomicBI2XFeeV8SignerRequestMax      = 25 << 20
	AtomicBI2XFeeV8ObservationReplyMax   = 23 << 20
	AtomicBI2XFeeV8OutcomeMax            = 2 << 20
)

type AtomicBI2XFeeV8Proof struct {
	Opening             *OwnerFeePlanProofV1 `json:"opening"`
	Exit                *OwnerFeeExitProofV1 `json:"exit"`
	CheckpointBytes     []byte               `json:"checkpointBytes"`
	CheckpointSignature []byte               `json:"checkpointSignature"`
	ReaderLeaseBytes    []byte               `json:"readerLeaseBytes"`
	RecipientBytes      []byte               `json:"recipientBytes"`
	RecipientSignature  []byte               `json:"recipientSignature"`
}

func (p AtomicBI2XFeeV8Proof) NativeProof() BI2XFeeNativeProofV8 {
	return BI2XFeeNativeProofV8{Opening: p.Opening, Exit: p.Exit, CheckpointBytes: p.CheckpointBytes, CheckpointSignature: p.CheckpointSignature, ReaderLeaseBytes: p.ReaderLeaseBytes, RecipientBytes: p.RecipientBytes, RecipientSignature: p.RecipientSignature}
}

type AtomicBI2XFeeV8ExecuteRequest struct {
	Symbol string               `json:"symbol"`
	Kind   string               `json:"kind"`
	Plan   []byte               `json:"plan"`
	Proof  AtomicBI2XFeeV8Proof `json:"proof"`
}
type AtomicBI2XFeeV8OriginalRequest struct {
	Symbol string `json:"symbol"`
	Kind   string `json:"kind"`
	Plan   []byte `json:"plan"`
}
type AtomicBI2XFeeV8ObservationRequest struct {
	Symbol                     string               `json:"symbol"`
	Kind                       string               `json:"kind"`
	Plan                       []byte               `json:"plan"`
	Proof                      AtomicBI2XFeeV8Proof `json:"proof"`
	CurrentCheckpointManifest  []byte               `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte               `json:"currentCheckpointSignature"`
}
type AtomicBI2XFeeV8IndependentSignRequest struct {
	Symbol                       string               `json:"symbol"`
	Kind                         string               `json:"kind"`
	Plan                         []byte               `json:"plan"`
	Proof                        AtomicBI2XFeeV8Proof `json:"proof"`
	CurrentCheckpointManifest    []byte               `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature   []byte               `json:"currentCheckpointSignature"`
	Reader                       []byte               `json:"reader"`
	WriterLeaseSHA256            string               `json:"writerLeaseSha256"`
	OriginalLeaseSHA256          string               `json:"originalLeaseSha256"`
	OriginalAuthenticationMillis int64                `json:"originalAuthenticationMillis"`
}
type AtomicBI2XFeeV8IndependentSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicBI2XFeeV8SignedObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicBI2XFeeV8PrestateRequest struct {
	Symbol string `json:"symbol"`
}
