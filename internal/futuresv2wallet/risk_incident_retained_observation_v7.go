package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"errors"
)

const RiskIncidentRetainedObservationPathV7 = "/internal/v7/futures/risk/incident/retained"
const RiskIncidentRetainedProofMaxV7 = 32 << 20
const RiskIncidentRetainedObservationMaxV7 = 88 << 20

var ErrRiskIncidentRetainedObservationV7 = errors.New("invalid independently retained V7 observation handoff")

// This is an independently provisioned transport pin, not a signer,
// economic proof or independently verified current incident authority.
// The matcher must authenticate the retained evidence separately and use
// the existing original-review verifier, including its opaque deferred proof.
type RiskIncidentRetainedObservationPinV7 struct {
	Scope                                  RiskIncidentOriginalReadScopeV7 `json:"scope"`
	OriginalReadSHA256                     string                          `json:"originalReadSha256"`
	RetainedProofSHA256                    string                          `json:"retainedProofSha256"`
	IndependentRetainedProofApprovalRef    string                          `json:"independentRetainedProofApprovalRef"`
	IndependentRetainedProofApprovalSHA256 string                          `json:"independentRetainedProofApprovalSha256"`
	ExpiresUnix                            int64                           `json:"expiresUnix"`
}

func OwnRiskIncidentRetainedObservationPinV7(p RiskIncidentRetainedObservationPinV7) (RiskIncidentRetainedObservationPinV7, bool) {
	s, ok := OwnRiskIncidentOriginalReadScopeV7(p.Scope)
	if !ok || p.ExpiresUnix != s.ExpiresUnix || !ownerModeIDsV3(p.IndependentRetainedProofApprovalRef) || !ownerModeDigestsV3(p.OriginalReadSHA256, p.RetainedProofSHA256, p.IndependentRetainedProofApprovalSHA256) || p.IndependentRetainedProofApprovalRef == s.ApprovalRef || p.IndependentRetainedProofApprovalSHA256 == s.ApprovalSHA256 || p.IndependentRetainedProofApprovalSHA256 == p.OriginalReadSHA256 || p.IndependentRetainedProofApprovalSHA256 == p.RetainedProofSHA256 || p.OriginalReadSHA256 == p.RetainedProofSHA256 {
		return RiskIncidentRetainedObservationPinV7{}, false
	}
	p.Scope = s
	return p, true
}

type RiskIncidentRetainedObservationV7 struct {
	Version                                int    `json:"version"`
	NativeOriginal                         []byte `json:"nativeOriginal"`
	RetainedProofOriginal                  []byte `json:"retainedProofOriginal"`
	RetainedProofSHA256                    string `json:"retainedProofSha256"`
	IndependentRetainedProofApprovalSHA256 string `json:"independentRetainedProofApprovalSha256"`
	ExpiresUnix                            int64  `json:"expiresUnix"`
}

// Validate bounded syntax and the exact configured digest only. No claims
// are made about origin, signature domains, proof semantics or economics.
func ValidRiskIncidentRetainedProofOriginalV7(raw []byte, p RiskIncidentRetainedObservationPinV7) bool {
	if len(raw) == 0 || len(raw) > RiskIncidentRetainedProofMaxV7 {
		return false
	}
	p, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok {
		return false
	}
	raw = bytes.Clone(raw)
	return raw[0] == '{' && raw[len(raw)-1] == '}' && json.Valid(raw) && ownerModeDigestV3(raw) == p.RetainedProofSHA256
}
func riskRetainedCheckV7(r RiskIncidentRetainedObservationV7, p RiskIncidentRetainedObservationPinV7, now int64) bool {
	p, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok || now < 1 || now >= p.ExpiresUnix || r.Version != 7 || r.ExpiresUnix != p.ExpiresUnix || r.RetainedProofSHA256 != p.RetainedProofSHA256 || r.IndependentRetainedProofApprovalSHA256 != p.IndependentRetainedProofApprovalSHA256 || len(r.NativeOriginal) == 0 || len(r.NativeOriginal) > RiskIncidentOriginalReadMaxV7 || ownerModeDigestV3(r.NativeOriginal) != p.OriginalReadSHA256 || !ValidRiskIncidentRetainedProofOriginalV7(r.RetainedProofOriginal, p) {
		return false
	}
	_, e := DecodeRiskIncidentOriginalReadbackV7(r.NativeOriginal, p.Scope)
	return e == nil
}

// This produces the exact handoff from two already independently scoped
// reads, not the semantic incident verdict. Own all byte snapshots before
// hashing or comparing; refuse a changed native head, original or proof.
func EncodeRiskIncidentRetainedObservationV7(first, second, proof []byte, p RiskIncidentRetainedObservationPinV7, now int64) ([]byte, error) {
	p, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok || len(first) == 0 || len(first) > RiskIncidentOriginalReadMaxV7 || len(second) != len(first) || len(proof) == 0 || len(proof) > RiskIncidentRetainedProofMaxV7 {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	first, second, proof = bytes.Clone(first), bytes.Clone(second), bytes.Clone(proof)
	if !bytes.Equal(first, second) {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	r := RiskIncidentRetainedObservationV7{7, first, proof, p.RetainedProofSHA256, p.IndependentRetainedProofApprovalSHA256, p.ExpiresUnix}
	if !riskRetainedCheckV7(r, p, now) {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > RiskIncidentRetainedObservationMaxV7 {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	return raw, nil
}

// The returned bytes are transport-correlated exact originals only. The
// receiver must verify the independently authenticated retained typed DTO
// and underlying original economic proof with its existing verifier.
func DecodeRiskIncidentRetainedObservationV7(raw []byte, p RiskIncidentRetainedObservationPinV7, now int64) (RiskIncidentRetainedObservationV7, error) {
	var r RiskIncidentRetainedObservationV7
	p, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok || now < 1 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > RiskIncidentRetainedObservationMaxV7 {
		return r, ErrRiskIncidentRetainedObservationV7
	}
	raw = bytes.Clone(raw)
	if !ownerModeDecodeV3(raw, &r, RiskIncidentRetainedObservationMaxV7) || !riskRetainedCheckV7(r, p, now) {
		return RiskIncidentRetainedObservationV7{}, ErrRiskIncidentRetainedObservationV7
	}
	return r, nil
}
