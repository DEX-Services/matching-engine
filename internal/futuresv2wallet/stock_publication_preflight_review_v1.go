package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"reflect"
)

// The independently admitted retained proof is exact canonical serialized
// original evidence, not a serialized opaque result or authority. Its
// entire digest and independent approval were pinned before the read.
// Reconstruct existing opaque verification from raw proofs under that pin.
type StockPublicationRetainedPrestateV1 struct {
	Pin        NativePlanPrestatePinV1 `json:"pin"`
	Reader     []byte                  `json:"reader"`
	Checkpoint []byte                  `json:"checkpoint"`
	Signature  []byte                  `json:"signature"`
}
type StockPublicationRetainedOrdinaryOriginalV1 struct {
	Pin       OwnerModeRecoveryPinV3 `json:"pin"`
	Plan      []byte                 `json:"plan"`
	Reader    []byte                 `json:"reader"`
	Manifest  []byte                 `json:"manifest"`
	Signature []byte                 `json:"signature"`
}
type StockPublicationRetainedUnequalOriginalV1 struct {
	Pin    StockUnequalOriginalReviewPinV1    `json:"pin"`
	Pre    StockPublicationRetainedPrestateV1 `json:"pre"`
	Reader []byte                             `json:"reader"`
}
type StockPublicationRetainedActiveV1 struct {
	Pin      StockUnionIndependentReviewPinV1            `json:"pin"`
	Current  StockPublicationRetainedPrestateV1          `json:"current"`
	Ordinary *StockPublicationRetainedOrdinaryOriginalV1 `json:"ordinary"`
	Unequal  *StockPublicationRetainedUnequalOriginalV1  `json:"unequal"`
}
type StockPublicationRetainedReviewV1 struct {
	Version    int                                    `json:"version"`
	Mode       string                                 `json:"mode"`
	Active     *StockPublicationRetainedActiveV1      `json:"active"`
	Historical *HistoricalStockIndependentReviewPinV1 `json:"historical"`
}

// A positively verified held review is still not publication, broker
// receipt, native ACK, cursor advancement, or Book adoption authority.
type StockPublicationVerifiedPreflightV1 struct {
	reference         StockPublicationPreflightReferenceV1
	event             []byte
	observed, expires int64
	proofSignerSPKI   []string
}

func (v StockPublicationVerifiedPreflightV1) HeldReview(now int64) (StockPublicationPreflightReferenceV1, []byte, string, bool) {
	if len(v.event) == 0 || now < v.observed || now >= v.expires {
		return StockPublicationPreflightReferenceV1{}, nil, "", false
	}
	return v.reference, bytes.Clone(v.event), StockPublicationPreflightHoldV1, true
}
func (v StockPublicationRetainedPrestateV1) verify(now int64) (NativePlanVerifiedPrestateV1, error) {
	return VerifyNativePlanPrestateV1(v.Pin, v.Reader, v.Checkpoint, v.Signature, now)
}
func VerifyStockPublicationHeldPreflightV1(raw []byte, p StockPublicationPreflightPinV1, now int64) (StockPublicationVerifiedPreflightV1, error) {
	var z StockPublicationVerifiedPreflightV1
	p, ok := OwnStockPublicationPreflightPinV1(p, now)
	if !ok {
		return z, ErrStockPublicationPreflightV1
	}
	envelope, e := DecodeStockPublicationPreflightV1(raw, p, now)
	if e != nil {
		return z, e
	}
	var proof StockPublicationRetainedReviewV1
	if !ownerModeDecodeV3(envelope.RetainedProofOriginal, &proof, StockPublicationPreflightProofMaxV1) || proof.Version != 1 || proof.Mode != p.Mode {
		return z, ErrStockPublicationPreflightV1
	}
	ref := p.Reference
	exp := p.ExpiresUnix
	var n int64
	var actor string
	var event []byte
	var signerSPKI []string
	addSigner := func(key []byte) bool {
		if len(key) != 32 {
			return false
		}
		spki, e := x509.MarshalPKIXPublicKey(ed25519.PublicKey(key))
		if e != nil {
			return false
		}
		signerSPKI = append(signerSPKI, ownerModeDigestV3(spki))
		return true
	}
	switch p.Mode {
	case StockPublicationHistoricalReviewModeV1:
		if proof.Active != nil || proof.Historical == nil {
			return z, ErrStockPublicationPreflightV1
		}
		h, ok := OwnHistoricalStockIndependentReviewPinV1(*proof.Historical, now)
		if !ok || !reflect.DeepEqual(h.Scope, *p.Historical) || h.RawReviewSHA256 != p.NativeReviewSHA256 {
			return z, ErrStockPublicationPreflightV1
		}
		v, e := VerifyHistoricalStockIndependentReviewV1(envelope.NativeReviewOriginal, h, now)
		if e != nil {
			return z, e
		}
		n, actor, event, ok = v.NativeEventForReview(now)
		if !ok {
			return z, ErrStockPublicationPreflightV1
		}
		exp = min(exp, v.expires)
	case StockPublicationActiveReviewModeV1:
		if proof.Active == nil || proof.Historical != nil {
			return z, ErrStockPublicationPreflightV1
		}
		a := proof.Active
		q, ok := OwnStockUnionIndependentReviewPinV1(a.Pin)
		if !ok || !reflect.DeepEqual(q.Scope, *p.Active) || q.RawReviewSHA256 != p.NativeReviewSHA256 {
			return z, ErrStockPublicationPreflightV1
		}
		current, e := a.Current.verify(now)
		if e != nil {
			return z, e
		}
		original := StockUnionVerifiedOriginalEvidenceV1{}
		if ref.Actor == "EXIT_UNEQUAL_PAIRED" {
			if a.Ordinary != nil || a.Unequal == nil {
				return z, ErrStockPublicationPreflightV1
			}
			u := a.Unequal
			if !addSigner(u.Pin.Scope.OriginalCheckpointSigner.Key) || !addSigner(u.Pin.Scope.CurrentCheckpointSigner.Key) {
				return z, ErrStockPublicationPreflightV1
			}
			// Verify the actual historical prestate at its independently authenticated
			// checkpoint observation time, not as a fresh executable authorization.
			var cp NativePlanCheckpointV1
			if !ownerModeDecodeV3(u.Pre.Checkpoint, &cp, 8192) || cp.ObservedUnix < 1 || cp.ObservedUnix > now {
				return z, ErrStockPublicationPreflightV1
			}
			pre, e := u.Pre.verify(cp.ObservedUnix)
			if e != nil {
				return z, e
			}
			v, e := VerifyStockUnequalOriginalV1(u.Reader, u.Pin, pre, current, now)
			if e != nil {
				return z, e
			}
			original.Unequal = &v
		} else {
			if a.Ordinary == nil || a.Unequal != nil {
				return z, ErrStockPublicationPreflightV1
			}
			o := a.Ordinary
			if !addSigner(q.OriginalRecoveryKey) {
				return z, ErrStockPublicationPreflightV1
			}
			switch ref.Actor {
			case "OPEN_OWNER", "OPEN_BOT":
				v, e := VerifyOwnerModeRecoveryV3(o.Pin, o.Plan, o.Reader, o.Manifest, o.Signature, now)
				if e != nil {
					return z, e
				}
				original.Open = &v
			case "EXIT_OWNER", "EXIT_BOT_CANCEL":
				v, e := VerifyAtomicV3ExitRecovery(o.Pin, o.Plan, o.Reader, o.Manifest, o.Signature, now)
				if e != nil {
					return z, e
				}
				original.Exit = &v
			default:
				return z, ErrStockPublicationPreflightV1
			}
		}
		v, e := VerifyStockUnionIndependentReviewV1(envelope.NativeReviewOriginal, q, current, original, now)
		if e != nil {
			return z, e
		}
		n, actor, event, ok = v.NativeEventForReview(now)
		if !ok {
			return z, ErrStockPublicationPreflightV1
		}
		exp = min(exp, v.expires)
	default:
		return z, ErrStockPublicationPreflightV1
	}
	if n != ref.DispatchNo || actor != ref.Actor || ownerModeDigestV3(event) != ref.EventSHA256 || now >= exp {
		return z, ErrStockPublicationPreflightV1
	}
	return StockPublicationVerifiedPreflightV1{reference: ref, event: bytes.Clone(event), observed: now, expires: exp, proofSignerSPKI: signerSPKI}, nil
}
