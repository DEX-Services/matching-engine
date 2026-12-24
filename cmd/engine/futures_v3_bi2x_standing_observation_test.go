//go:build linux || darwin

package main

import (
	"context"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func TestStandardBI2XAtomicObservationRequiresProtectedReader(t *testing.T) {
	if o, e := captureStandardBI2XAtomicObservation(context.Background(), nil, standardBI2XAtomicObservationPin{}); o != nil || e == nil {
		t.Fatal("missing protected reader supplied mark")
	}
	var missing *standardBI2XAtomicObservation
	if missing.verifyMarkedPlan(wallet.BI2XAtomicPlanV1{}) == nil {
		t.Fatal("missing actual observed mark accepted")
	}
}
