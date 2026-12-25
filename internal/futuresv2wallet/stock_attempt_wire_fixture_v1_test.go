package futuresv2wallet

// Existing transport-only mock tests intentionally do not exercise real
// authorization/attempt state; the new journal regression uses the actual
// public submission methods and exact audited native proof fixture.
func stockAttemptSyntheticWirePermitV1([]byte, []byte) bool { return true }
