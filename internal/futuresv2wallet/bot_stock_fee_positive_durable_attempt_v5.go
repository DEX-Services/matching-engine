//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

const stockFeeBotPositiveAttemptMaxV5 = 24 << 10

// Only public identity and signed-original commitments are retained. No raw
// signing key, exchange token, private authority or complete grant is stored.
type stockFeeBotPositiveDurableAttemptV5 struct {
	Version                          int                                  `json:"version"`
	Kind                             string                               `json:"kind"`
	Scope                            StockFeeBotOpenScopeV5               `json:"scope"`
	Commit                           StockFeeBotPreadmissionCommitmentsV5 `json:"commit"`
	PlanRef                          string                               `json:"planRef"`
	RequestSHA256                    string                               `json:"requestSha256"`
	AuthoritySHA256                  string                               `json:"authoritySha256"`
	AdmissionRowSHA256               string                               `json:"admissionRowSha256"`
	CommittedObserverSHA256          string                               `json:"committedObserverSha256"`
	CommittedObserverSignatureSHA256 string                               `json:"committedObserverSignatureSha256"`
	AdmissionTransactionID           string                               `json:"admissionTransactionId"`
	PublicationSHA256                string                               `json:"publicationSha256"`
	PublicationSignatureSHA256       string                               `json:"publicationSignatureSha256"`
	PreDispatch                      int64                                `json:"preDispatch"`
	StartedUnix                      int64                                `json:"startedUnix"`
	ExpiresUnix                      int64                                `json:"expiresUnix"`
	RequestExpiresUnix               int64                                `json:"requestExpiresUnix"`
	Origin                           string                               `json:"origin"`
	Server                           StockFeeBotOriginalTLSIdentityV5     `json:"server"`
	Writer                           StockFeeBotOriginalTLSIdentityV5     `json:"writer"`
	Reader                           StockFeeBotOriginalTLSIdentityV5     `json:"reader"`
	NativeActor                      StockFeeBotOriginalTLSIdentityV5     `json:"nativeActor"`
}

func (a stockFeeBotPositiveDurableAttemptV5) valid() bool {
	if a.Version != 5 || a.Kind != "STOCK_FEE_V5_BOT_PRIVATE_DURABLE_ATTEMPT" || !a.Scope.valid() || a.Commit.Scope != a.Scope || !a.Commit.Bytes.valid() ||
		!ownerModeIDsV3(a.PlanRef) || !ownerModeDigestsV3(a.RequestSHA256, a.AuthoritySHA256, a.AdmissionRowSHA256, a.CommittedObserverSHA256, a.CommittedObserverSignatureSHA256,
		a.PublicationSHA256, a.PublicationSignatureSHA256, a.Commit.GrantEvidenceSHA256, a.Commit.BindingEvidenceSHA256, a.Commit.EnrollmentSignatureSHA256, a.Commit.DurableChildClaimSHA256, a.Commit.AuthorityRosterSHA256) ||
		!stockFeeBotPrivateXIDV5(a.AdmissionTransactionID) || a.PreDispatch < 0 || a.StartedUnix <= 0 || a.StartedUnix < a.Commit.NotBeforeUnix ||
		a.StartedUnix >= a.ExpiresUnix || a.ExpiresUnix > a.RequestExpiresUnix || a.RequestExpiresUnix > a.Commit.ExpiresUnix || a.RequestExpiresUnix > a.Scope.RegistryReadExpiresUnix {
		return false
	}
	origin, ok := strings.CutPrefix(a.Origin, "https://")
	ip, e := netip.ParseAddrPort(origin)
	if !ok || e != nil || ip.String() != origin || !ip.Addr().Is4() || ip.Port() == 0 || (!ip.Addr().IsPrivate() && !ip.Addr().IsLoopback()) {
		return false
	}
	for _, p := range []StockFeeBotOriginalTLSIdentityV5{a.Server, a.Writer, a.Reader, a.NativeActor} {
		if len(p.URI) > 512 {
			return false
		}
	}
	return stockFeeBotPositivePrivateTLSRosterV5(StockFeeBotPositivePrivateClientConfigV5{Server: a.Server, Writer: a.Writer, Reader: a.Reader, NativeActor: a.NativeActor}, nil)
}

// One marker for the stable independently admitted first root, irrespective
// of later worker generation, proof horizon, aliases, and request digests.
// No path supplied by a remote party is used for marker selection.
func stockFeeBotPositiveAttemptNameV5(s StockFeeBotOpenScopeV5) string {
	if !s.Root.Valid() {
		return ""
	}
	return "stock-fee-v5-bot-first-" + s.Root.RootSHA256 + ".intent"
}
func stockFeeBotPositiveAttemptBytesV5(a stockFeeBotPositiveDurableAttemptV5) ([]byte, bool) {
	if !a.valid() {
		return nil, false
	}
	b, e := json.Marshal(a)
	return b, e == nil && len(b) > 0 && len(b) <= stockFeeBotPositiveAttemptMaxV5
}

// Reuse the previously reviewed generic OS owner-directory/physical file
// checks used by the separate BI2X attempt journal, without sharing marker
// identity or either custody lane's authority. No directory provisioning.
func claimStockFeeBotPositiveAttemptV5(dir string, a stockFeeBotPositiveDurableAttemptV5) error {
	name := stockFeeBotPositiveAttemptNameV5(a.Scope)
	raw, ok := stockFeeBotPositiveAttemptBytesV5(a)
	if name == "" || !ok {
		return ErrAuthority
	}
	root, d, e := bi2xFencedAttemptRootV8(dir)
	if e != nil {
		return ErrAuthority
	}
	defer root.Close()
	defer d.Close()
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrUnknown
	}
	defer f.Close()
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || !bi2xFencedMarkerSameV8(root, name, f) || f.Sync() != nil || d.Sync() != nil ||
		!bi2xFencedMarkerSameV8(root, name, f) || !bi2xFencedAttemptDirectorySameV8(dir, d) {
		return ErrUnknown
	}
	return nil
}

// Existence, malformed/partial marker or read failure is not absence and
// cannot permit any retry. An exact marker enables independent read only.
func readStockFeeBotPositiveAttemptV5(dir string, scope StockFeeBotOpenScopeV5) (stockFeeBotPositiveDurableAttemptV5, bool) {
	var z stockFeeBotPositiveDurableAttemptV5
	name := stockFeeBotPositiveAttemptNameV5(scope)
	if name == "" {
		return z, false
	}
	root, d, e := bi2xFencedAttemptRootV8(dir)
	if e != nil {
		return z, false
	}
	defer root.Close()
	defer d.Close()
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return z, false
	}
	defer f.Close()
	if !bi2xFencedMarkerSameV8(root, name, f) {
		return z, false
	}
	raw, e := io.ReadAll(io.LimitReader(f, stockFeeBotPositiveAttemptMaxV5+1))
	var a stockFeeBotPositiveDurableAttemptV5
	if e != nil || len(raw) > stockFeeBotPositiveAttemptMaxV5 || json.Unmarshal(raw, &a) != nil || a.Scope != scope {
		return z, false
	}
	canonical, ok := stockFeeBotPositiveAttemptBytesV5(a)
	if !ok || !bytes.Equal(raw, canonical) || !bi2xFencedMarkerSameV8(root, name, f) || !bi2xFencedAttemptDirectorySameV8(dir, d) {
		return z, false
	}
	return a, true
}
func verifyStockFeeBotPositiveAttemptV5(dir string, a stockFeeBotPositiveDurableAttemptV5) bool {
	got, ok := readStockFeeBotPositiveAttemptV5(dir, a.Scope)
	return ok && got == a
}
func (a stockFeeBotPositiveDurableAttemptV5) attempt() stockFeeBotPositivePrivateAttemptV5 {
	return stockFeeBotPositivePrivateAttemptV5{a.Scope, a.Commit, a.PlanRef, a.PublicationSHA256, a.PublicationSignatureSHA256, "", a.PreDispatch, a.StartedUnix, a.ExpiresUnix}
}
