package futuresv2wallet

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestAtomicBI2XFeeV8SeparateRoleUsesExactLeafKeys(t *testing.T) {
	cfg := func(suffix, port string, seed byte, serial int64) AtomicBI2XFeeV8ClientConfig {
		c := v8ClientFixtureTLSIdentity(t, "spiffe://fixture.local/v8/client-"+suffix, seed, serial)
		c.WalletURI = "spiffe://fixture.local/v8/server-" + suffix
		c.Origin = "https://127.0.0.1:" + port
		return AtomicBI2XFeeV8ClientConfig{TLS: c, ServerSPKISHA256: rnTestHash("independent server " + suffix), Mode: "PRESTATE", ReleaseRef: "fixture-release", ReleaseEpoch: 3, WriterGeneration: 4, LeaseSHA256: rnTestHash("fixture exact lease")}
	}
	client := func(p AtomicBI2XFeeV8ClientConfig) *AtomicBI2XFeeV8Client {
		t.Helper()
		got, e := NewAtomicBI2XFeeV8Client(p)
		if e != nil {
			t.Fatal("configured exact role", e)
		}
		t.Cleanup(got.Close)
		return got
	}
	// Use the real role constructors with retained synthetic CANCEL proof.
	// Distinct leaves share a CA key but not either role's mTLS leaf keys.
	f := bi2xFeeSignedCancelFixtureV8(t)
	original := func(p AtomicBI2XFeeV8ClientConfig) AtomicBI2XFeeV8ClientConfig {
		p.Mode, p.ExpectedKind = "RECOVERY", "CANCEL"
		p.ReleaseRef, p.ReleaseEpoch, p.WriterGeneration = f.pin.Current.ReleaseRef, f.pin.Current.ReleaseEpoch, f.pin.Current.WriterGeneration
		p.LeaseSHA256, p.ExpectedOuterPlanSHA256 = f.pin.Current.LeaseSHA256, f.pin.OuterPlanSHA256
		p.NativePins, p.OriginalPlan, p.OriginalProof = f.pin.OriginalPins, f.plan, f.proof
		p.OriginalLeaseSHA256, p.OriginalAuthenticationMillis = f.pin.OriginalLeaseSHA256, f.pin.OriginalAuthenticationMillis
		p.CurrentLatestExpiryUnix = time.Now().UTC().Unix() + 30
		p.CurrentCheckpointSigner = f.pin.CurrentCheckpointSigner
		p.RecoverySigner = OwnerFeeSignerPinV1{Ref: f.pin.Current.RecoverySignerRef, Key: f.pin.Current.RecoverySigner}
		return p
	}
	aCfg := cfg("a", "1", 92, 2)
	a := client(aCfg)
	freshB := cfg("b", "2", 93, 3)
	if a.SeparateRole(client(freshB)) {
		t.Fatal("same-mode client counted as a distinct role")
	}
	bCfg := original(freshB)
	b := client(bCfg)
	if !a.SeparateRole(b) || !b.SeparateRole(a) {
		t.Fatal("valid separate role keys did not compose")
	}
	reissuedCfg := cfg("reissued", "3", 92, 4)
	la, ea := tls.X509KeyPair(aCfg.TLS.WriterCertPEM, aCfg.TLS.WriterKeyPEM)
	lb, eb := tls.X509KeyPair(reissuedCfg.TLS.WriterCertPEM, reissuedCfg.TLS.WriterKeyPEM)
	if ea != nil || eb != nil || ownerModeDigestV3(la.Leaf.Raw) == ownerModeDigestV3(lb.Leaf.Raw) || ownerModeDigestV3(la.Leaf.RawSubjectPublicKeyInfo) != ownerModeDigestV3(lb.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("fixture must use different certs with one actual underlying key")
	}
	reissued := client(original(reissuedCfg))
	if a.SeparateRole(reissued) || reissued.SeparateRole(a) {
		t.Fatal("reissued role URI/leaf did not change the actual client key")
	}
	for _, change := range []func(*AtomicBI2XFeeV8ClientConfig){
		func(p *AtomicBI2XFeeV8ClientConfig) { p.ServerSPKISHA256 = a.serverSPKISHA256 },
		func(p *AtomicBI2XFeeV8ClientConfig) { p.ServerSPKISHA256 = a.clientSPKISHA256 },
		func(p *AtomicBI2XFeeV8ClientConfig) { p.TLS.WalletURI = a.writerURI },
		func(p *AtomicBI2XFeeV8ClientConfig) { p.TLS.Origin = a.base },
	} {
		q := bCfg
		change(&q)
		other := client(q)
		if a.SeparateRole(other) || other.SeparateRole(a) {
			t.Fatal("role reused a leaf pin, cross-role URI, or listener")
		}
	}
	ac := aCfg
	ac.ServerSPKISHA256 = b.clientSPKISHA256
	if client(ac).SeparateRole(b) {
		t.Fatal("first server reused second client key")
	}
	ac.ServerSPKISHA256 = a.clientSPKISHA256
	if c, e := NewAtomicBI2XFeeV8Client(ac); e == nil {
		c.Close()
		t.Fatal("own mTLS client and server key aliased")
	}
}
