package main

import (
	"bytes"
	"context"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"time"
)

// Native SQL read_atomic_cross_v1_current(rel,epoch,account,symbol,writer,
// generation,lease_hash) returns exactly roster_bytes and head_bytes. A real
// independently admitted checkpoint reader is required; no such transport,
// DB adapter, issuer, activation or actor registration is fabricated here.
type standardCrossNativeCurrentReaderV6 interface {
	ReadCrossNativeCurrent(context.Context, wallet.CrossNativeReadLeaseV6) (wallet.CrossNativeReadbackV6, error)
}
type standardCrossNativeCurrentBindingV6 struct {
	lease           wallet.CrossNativeReadLeaseV6
	reader          standardCrossNativeCurrentReaderV6
	witness         []byte
	pin             wallet.CrossWitnessPinV1
	target, purpose string
}

func bindCrossNativeCurrentV6(l wallet.CrossNativeReadLeaseV6, r standardCrossNativeCurrentReaderV6, witness []byte, pin wallet.CrossWitnessPinV1, target, purpose string) (*standardCrossNativeCurrentBindingV6, error) {
	if !standardV3RecoveryReaderPresent(r) || len(witness) == 0 || len(witness) > 4<<20 {
		return nil, errV2LaneAuthority
	}
	witness = bytes.Clone(witness)
	h, _, e := wallet.CrossNativeExpectedTargetV6(witness, pin, target, purpose, time.Now().UnixMilli())
	if e != nil || !l.Matches(pin.Scope, target, h) {
		return nil, errV2LaneAuthority
	}
	return &standardCrossNativeCurrentBindingV6{l, r, witness, pin, target, purpose}, nil
}
func (b *standardCrossNativeCurrentBindingV6) readVerified(ctx context.Context) (wallet.CrossNativeVerifiedReadbackV6, error) {
	var z wallet.CrossNativeVerifiedReadbackV6
	if b == nil || ctx == nil || ctx.Err() != nil || !standardV3RecoveryReaderPresent(b.reader) {
		return z, wallet.ErrUnknown
	}
	h, expiry, e := wallet.CrossNativeExpectedTargetV6(b.witness, b.pin, b.target, b.purpose, time.Now().UnixMilli())
	if e != nil || !b.lease.Matches(b.pin.Scope, b.target, h) {
		return z, wallet.ErrUnknown
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	checked, done := context.WithDeadline(bounded, time.UnixMilli(expiry))
	defer done()
	read := func() (wallet.CrossNativeVerifiedReadbackV6, wallet.CrossNativeReadbackV6, error) {
		if checked.Err() != nil {
			return z, wallet.CrossNativeReadbackV6{}, wallet.ErrUnknown
		}
		raw, e := b.reader.ReadCrossNativeCurrent(checked, b.lease)
		if e != nil || checked.Err() != nil || len(raw.RosterBytes) == 0 || len(raw.RosterBytes) > 4<<20 || len(raw.HeadBytes) == 0 || len(raw.HeadBytes) > 65536 {
			return z, wallet.CrossNativeReadbackV6{}, wallet.ErrUnknown
		}
		raw = wallet.CrossNativeReadbackV6{RosterBytes: bytes.Clone(raw.RosterBytes), HeadBytes: bytes.Clone(raw.HeadBytes)}
		v, e := wallet.VerifyCrossNativeCurrentReadbackV6(raw, b.witness, b.pin, b.target, b.purpose, time.Now().UnixMilli())
		if e != nil || checked.Err() != nil {
			return z, wallet.CrossNativeReadbackV6{}, wallet.ErrUnknown
		}
		return v, raw, nil
	}
	_, one, e := read()
	if e != nil {
		return z, e
	}
	v, two, e := read()
	if e != nil || !bytes.Equal(one.RosterBytes, two.RosterBytes) || !bytes.Equal(one.HeadBytes, two.HeadBytes) || checked.Err() != nil || time.Now().UnixMilli() >= expiry {
		return z, wallet.ErrUnknown
	}
	return v, nil
}
