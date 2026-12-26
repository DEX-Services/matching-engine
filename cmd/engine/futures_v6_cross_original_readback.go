package main

import (
	"context"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Explicit optional protected V6 retained proof. The old abstract reader
// cannot stand in for either admitted fixed native transport. This does not
// participate in default engine startup and gives no trading permission.
func verifyStandardCrossNativeOriginalV6(ctx context.Context, current *wallet.CrossV6CurrentReadClient, original *wallet.CrossV6OriginalReadClient, lease wallet.CrossNativeReadLeaseV6, proof wallet.CrossV6ProtectedOriginalProof) ([]byte, error) {
	return wallet.ReviewCrossV6ProtectedOriginal(ctx, current, original, lease, proof)
}
