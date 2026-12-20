//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const interopMarker = "BITDX_FUTURES_V2_STANDARD_WALLET_INTEROP_V1\n"

type interopPlan struct {
	Origin     string        `json:"origin"`
	WalletURI  string        `json:"walletUri"`
	WriterURI  string        `json:"writerUri"`
	Symbol     string        `json:"symbol"`
	Writer     string        `json:"writer"`
	Epoch      int64         `json:"epoch"`
	LeaseToken string        `json:"leaseToken"`
	Steps      []interopStep `json:"steps"`
}

type interopStep struct {
	Command     Command `json:"command"`
	Expect      string  `json:"expect"`
	Replayed    *bool   `json:"replayed,omitempty"`
	WriterEpoch int64   `json:"writerEpoch,omitempty"`
	HTTPStatus  int     `json:"httpStatus,omitempty"`
}

func ownerMode(fi os.FileInfo, mode os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm() == mode
}

func readInteropFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	path := filepath.Join(dir, name)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || !ownerMode(before, 0600) || before.Size() > 65536 {
		t.Fatal("invalid private interoperability fixture file", name)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("could not open synthetic fixture file", name)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("synthetic fixture file replaced", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) > 65536 {
		t.Fatal("synthetic fixture read failed", name)
	}
	return b
}

// TestStandardWalletInteropProbe is an opt-in test subprocess for the other
// repository's guarded disposable PostgreSQL + loopback wallet fixture. It
// accepts no ambient endpoint/credentials and reports no private lease values.
func TestStandardWalletInteropProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_WALLET_INTEROP_DIR")
	if dir == "" {
		t.Skip("requires an explicitly provisioned disposable standard wallet fixture")
	}
	before, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) ||
		!strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!before.IsDir() || !ownerMode(before, 0700) {
		t.Fatal("invalid private wallet interoperability fixture directory")
	}
	if string(readInteropFile(t, dir, "marker")) != interopMarker {
		t.Fatal("missing wallet interoperability fixture marker")
	}
	var plan interopPlan
	dec := json.NewDecoder(bytes.NewReader(readInteropFile(t, dir, "probe.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil || dec.Decode(new(any)) != io.EOF || len(plan.Steps) < 1 || len(plan.Steps) > 16 {
		t.Fatal("invalid fixture command plan")
	}
	u, err := url.Parse(plan.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(plan.WalletURI, "spiffe://fixture.local/") ||
		!strings.HasPrefix(plan.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("fixture may contact only an exact synthetic loopback wallet")
	}
	c, err := NewClient(Config{
		Origin: plan.Origin, ServerName: "127.0.0.1", WalletURI: plan.WalletURI, WriterURI: plan.WriterURI,
		Symbol: plan.Symbol, Writer: plan.Writer,
		ServerCAPEM:   readInteropFile(t, dir, "wallet-ca.pem"),
		WriterCertPEM: readInteropFile(t, dir, "writer-cert.pem"),
		WriterKeyPEM:  readInteropFile(t, dir, "writer-key.pem"),
	})
	if err != nil {
		t.Fatal("invalid synthetic matcher identity")
	}
	defer c.Close()
	l, err := NewLease(plan.Symbol, plan.Writer, plan.Epoch, plan.LeaseToken)
	if err != nil {
		t.Fatal("invalid synthetic wallet lease")
	}
	ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	// Validate the complete plan before sending its first synthetic mutation.
	for i, step := range plan.Steps {
		if !ordinaryStandardCommand(step.Command) || step.Command.Symbol != plan.Symbol {
			t.Fatalf("out-of-scope fixture step %d", i+1)
		}
		switch step.Expect {
		case "applied":
			if step.Replayed == nil || step.WriterEpoch < 1 || step.HTTPStatus != 0 {
				t.Fatalf("invalid synthetic applied assertion %d", i+1)
			}
		case "rejected":
			if step.HTTPStatus < 400 || step.HTTPStatus >= 500 || step.Replayed != nil || step.WriterEpoch != 0 {
				t.Fatalf("invalid synthetic rejected assertion %d", i+1)
			}
		case "unknown":
			if step.HTTPStatus != 0 || step.Replayed != nil || step.WriterEpoch != 0 {
				t.Fatalf("invalid synthetic uncertainty assertion %d", i+1)
			}
		default:
			t.Fatalf("invalid synthetic expectation %d", i+1)
		}
	}
	for i, step := range plan.Steps {
		out, err := c.Execute(ctx, l, step.Command)
		switch step.Expect {
		case "applied":
			if err != nil || out.Replayed != *step.Replayed || out.WriterEpoch != step.WriterEpoch {
				t.Fatalf("synthetic effect %d did not return the expected exact receipt (%v)", i+1, err)
			}
		case "rejected":
			var reject *Rejected
			if !errors.As(err, &reject) || reject.Status != step.HTTPStatus {
				t.Fatalf("synthetic effect %d did not return the expected definitive rejection (%v)", i+1, err)
			}
		case "unknown":
			if !errors.Is(err, ErrUnknown) {
				t.Fatalf("synthetic effect %d did not remain unknown (%v)", i+1, err)
			}
		}
	}
	t.Logf("verified %d ordinary standard-wallet synthetic outcomes", len(plan.Steps))
}
