package main

import (
	"context"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type bi2xFeeNoReadTestV8 struct{ calls int }

func (r *bi2xFeeNoReadTestV8) ReadOriginalBI2XFeeV8(context.Context, wallet.BI2XFeeRecoveryLeaseV8, string) ([]byte, error) {
	r.calls++
	return nil, wallet.ErrUnknown
}
func TestBI2XFeeRecoveryV8RefusesUnsignedInputsBeforeRoleRead(t *testing.T) {
	r := &bi2xFeeNoReadTestV8{}
	b := standardBI2XFeeRecoveryBinding{reader: r}
	if a, e := newStandardBI2XFeeRecoveryAttempt(b, wallet.BI2XFeeRecoveryInputsV8{}, "", ""); e == nil || a != nil {
		t.Fatal("unsigned inputs created private recovery")
	}
	bad := &standardBI2XFeeRecoveryAttempt{binding: b}
	if _, e := bad.originalReplay(context.Background()); e == nil || r.calls != 0 {
		t.Fatal("unsigned recovery called native role")
	}
	if _, e := bad.restoreCurrent(context.Background()); e == nil || r.calls != 0 {
		t.Fatal("unsigned recovery built Book")
	}
	if _, e := wallet.NewBI2XFeeRecoveryLeaseV8("BTC-BI2XUSD", "writer", 1, "not-a-valid-lease"); e == nil {
		t.Fatal("stock lease accepted as BI2X fee")
	}
}
