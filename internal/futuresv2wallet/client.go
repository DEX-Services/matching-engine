// Package futuresv2wallet implements only the private standard settlement
// transport. It is not installed at startup and does not issue authority,
// start a wallet, recover a Book, or fall back to V1/the disposable lab.
package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
)

const (
	SettlementPath    = "/internal/v2/futures/settlement"
	WriterOwnerHeader = "X-BitDx-Writer"
	WriterEpochHeader = "X-BitDx-Writer-Epoch"
	WriterTokenHeader = "X-BitDx-Lease-Token"
	maxResponse       = 4096
)

var (
	ErrAuthority = errors.New("standard Futures V2 wallet identity or scoped lease is unavailable")
	ErrUnknown   = errors.New("standard Futures V2 effect outcome unproved; keep the original effect identity and reconcile")
	writerID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_-]{0,95}$`)
	leaseToken   = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)
)

type Rejected struct{ Status int }

func (e *Rejected) Error() string {
	return fmt.Sprintf("standard Futures V2 wallet rejected effect before commitment (HTTP %d)", e.Status)
}

// Config is explicitly provisioned. Issuer roots, service name, and identity
// URIs are never discovered from the remote server, ambient roots or env.
type Config struct {
	Origin, ServerName, WalletURI, WriterURI, Symbol, Writer string
	ServerCAPEM, WriterCertPEM, WriterKeyPEM                 []byte
}

func (Config) String() string     { return "private Futures V2 wallet transport configuration" }
func (c Config) GoString() string { return c.String() }

// MarshalJSON denies accidental private key serialization.
func (Config) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

// Lease is a supplied wallet-issued capability, not a locally granted
// permission. The wallet checks ownership/expiry using its clock inside the
// transaction even for replay. Do not persist or expose the token.
type Lease struct {
	symbol, owner, token string
	epoch                int64
}

func (Lease) String() string     { return "private exact-contract Futures V2 wallet lease" }
func (l Lease) GoString() string { return l.String() }

// Matches checks the lease binding without exposing the capability. It is not
// a substitute for canonical wallet transaction-time fencing.
func (l Lease) Matches(symbol, owner string, epoch int64) bool {
	return l.symbol == symbol && l.owner == owner && l.epoch == epoch && epoch > 0 && leaseToken.MatchString(l.token)
}

// MatchesCommitment verifies the signed SHA-256 commitment to the exact
// opaque wallet lease without exposing the capability.
func (l Lease) MatchesCommitment(expected string) bool {
	if !leaseToken.MatchString(l.token) || len(expected) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(l.token))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(hex.EncodeToString(h[:]))) == 1
}

func NewLease(symbol, owner string, epoch int64, token string) (Lease, error) {
	if !futuresv2scope.EligibleContract(symbol) || !writerID.MatchString(owner) || epoch < 1 || !leaseToken.MatchString(token) {
		return Lease{}, ErrAuthority
	}
	return Lease{symbol: symbol, owner: owner, epoch: epoch, token: token}, nil
}

type Client struct {
	url, symbol, writer string
	http                *http.Client
}

// MatchesBinding is a structural transport binding check; it is not
// proof of a current lease or approval and performs no network I/O.
func (c *Client) MatchesBinding(symbol, writer string) bool {
	return c != nil && c.http != nil && c.symbol == symbol && c.writer == writer
}

func NewClient(cfg Config) (*Client, error) {
	if !futuresv2scope.EligibleContract(cfg.Symbol) || !writerID.MatchString(cfg.Writer) {
		return nil, ErrAuthority
	}
	target, transport, e := privateAuthorityTransport(cfg, SettlementPath)
	if e != nil {
		return nil, e
	}
	return &Client{url: target, symbol: cfg.Symbol, writer: cfg.Writer, http: transport}, nil
}

// A common pinned, no-redirect transport, not a common capability. The
// settlement/wallet writer and publisher types issue entirely distinct requests.
func privateAuthorityTransport(cfg Config, path string) (string, *http.Client, error) {
	return privateAuthorityTransportWithPin(cfg, path, "")
}

func privateAuthorityTransportWithPin(cfg Config, path string, spkiSHA256 string) (string, *http.Client, error) {
	if spkiSHA256 != "" && !validRecoveryDigest(spkiSHA256) {
		return "", nil, ErrAuthority
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.Hostname() != cfg.ServerName || strings.HasSuffix(cfg.ServerName, ".") ||
		u.Opaque != "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		!validIdentityURI(cfg.WalletURI) || !validIdentityURI(cfg.WriterURI) || cfg.WalletURI == cfg.WriterURI {
		return "", nil, ErrAuthority
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", nil, ErrAuthority
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.ServerCAPEM) {
		return "", nil, ErrAuthority
	}
	writerCert, err := tls.X509KeyPair(cfg.WriterCertPEM, cfg.WriterKeyPEM)
	if err != nil || writerCert.Leaf == nil || !exactIdentity(writerCert.Leaf, cfg.WriterURI) {
		return "", nil, ErrAuthority
	}
	u.Path = path
	addr := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	tr := &http.Transport{
		Protocols: p, DisableCompression: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ServerName: cfg.ServerName, RootCAs: roots,
			Certificates: []tls.Certificate{writerCert},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || !exactIdentity(cs.PeerCertificates[0], cfg.WalletURI) {
					return ErrAuthority
				}
				if spkiSHA256 != "" {
					pin := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
					if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(pin[:])), []byte(spkiSHA256)) != 1 {
						return ErrAuthority
					}
				}
				return nil
			},
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != addr {
				return nil, ErrAuthority
			}
			return dialer.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second,
		IdleConnTimeout: 10 * time.Second, MaxIdleConns: 2, MaxConnsPerHost: 4, MaxResponseHeaderBytes: maxResponse,
	}
	return u.String(), &http.Client{
		Transport: tr, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func validIdentityURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u != nil && u.Scheme == "spiffe" && u.Hostname() != "" && u.Port() == "" && u.User == nil &&
		u.Opaque == "" && u.Path != "" && u.Path != "/" && u.RawPath == "" && u.RawQuery == "" &&
		!u.ForceQuery && u.Fragment == "" && u.RawFragment == "" && u.String() == s
}

func exactIdentity(cert *x509.Certificate, want string) bool {
	return len(cert.URIs) == 1 && cert.URIs[0].String() == want
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// Execute retries only unknown outcomes, once, with byte-identical canonical
// command and the same effect ID. An otherwise definitive rejection after an
// ambiguous attempt cannot establish that the original did not commit.
func (c *Client) Execute(ctx context.Context, lease Lease, cmd Command) (Receipt, error) {
	if !ordinaryStandardCommand(cmd) {
		return Receipt{}, ErrInvalid
	}
	if c == nil || ctx == nil || c.http == nil || c.symbol != cmd.Symbol || lease.symbol != c.symbol ||
		lease.owner != c.writer || lease.epoch < 1 || !leaseToken.MatchString(lease.token) {
		return Receipt{}, ErrAuthority
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		return Receipt{}, ErrInvalid
	}
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(b))
		if err != nil {
			return Receipt{}, ErrAuthority
		}
		// net/http must not silently replay an idempotency-key-bearing POST;
		// this loop owns the number and exact identity of retry attempts.
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", cmd.EffectID)
		req.Header.Set(WriterOwnerHeader, lease.owner)
		req.Header.Set(WriterEpochHeader, strconv.FormatInt(lease.epoch, 10))
		req.Header.Set(WriterTokenHeader, lease.token)
		res, err := c.http.Do(req)
		if err != nil {
			continue
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			switch res.StatusCode {
			case http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity:
				if attempt == 0 {
					return Receipt{}, &Rejected{Status: res.StatusCode}
				}
				return Receipt{}, ErrUnknown
			default:
				if res.StatusCode >= 500 || res.StatusCode == http.StatusRequestTimeout {
					continue
				}
				return Receipt{}, ErrUnknown // no redirects or alternative route
			}
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		_ = res.Body.Close()
		media, _, mediaErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if err == nil && mediaErr == nil && media == "application/json" &&
			len(res.Header.Values("Content-Type")) == 1 && res.Header.Get("Content-Encoding") == "" {
			if out, ok := exactReceipt(raw, cmd, lease, digest); ok {
				return out, nil
			}
		}
	}
	return Receipt{}, ErrUnknown
}

// The narrowly provisioned standard operation is ordinary LIMIT GTC only.
// The full lab ABI remains available for tagged compatibility, not through
// this client. Liquidation, ADL, and recovery-window proof need separate review.
func ordinaryStandardCommand(c Command) bool {
	if c.ValidateEnvelope() != nil || c.IncidentID != "" || c.WindowID != "" || c.WindowVersion != 0 {
		return false
	}
	switch c.Kind {
	case "reserve":
		return c.TimeInForce == "GTC"
	case "execute", "cancel":
		return true
	default:
		return false
	}
}

func exactReceipt(raw []byte, cmd Command, lease Lease, digest string) (Receipt, bool) {
	var out Receipt
	if len(raw) == 0 || len(raw) > maxResponse {
		return out, false
	}
	// Decoder.DisallowUnknownFields alone accepts duplicate keys and null
	// scalar values. Bind every flat receipt key strictly before decoding.
	dec := json.NewDecoder(bytes.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return out, false
	}
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		k, ok := token.(string)
		if err != nil || !ok || seen[k] {
			return out, false
		}
		switch k {
		case "effectId", "kind", "symbol", "evidenceId", "incidentId", "windowId", "version", "replayed", "status",
			"revenueRaw", "recoveredProfitRaw", "treasuryRaw", "unfundedRaw", "commandDigest", "writerEpoch":
		default:
			return out, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return out, false
		}
		seen[k] = true
	}
	end, err := dec.Token()
	if end != json.Delim('}') || err != nil {
		return out, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return out, false
	}
	for _, k := range []string{"effectId", "kind", "symbol", "version", "replayed", "status",
		"revenueRaw", "recoveredProfitRaw", "treasuryRaw", "unfundedRaw", "commandDigest", "writerEpoch"} {
		if !seen[k] {
			return out, false
		}
	}
	if json.Unmarshal(raw, &out) != nil {
		return out, false
	}
	return out, out.EffectID == cmd.EffectID && out.Kind == cmd.Kind && out.Symbol == cmd.Symbol &&
		out.EvidenceID == cmd.EvidenceID && out.IncidentID == cmd.IncidentID && out.WindowID == cmd.WindowID &&
		out.Version > 0 && out.Status == "applied" && out.CommandDigest == digest && out.WriterEpoch > 0 &&
		out.WriterEpoch <= lease.epoch && (out.Replayed || out.WriterEpoch == lease.epoch) &&
		out.RevenueRaw >= 0 && out.RecoveredProfitRaw == 0 && out.TreasuryRaw == 0 && out.UnfundedRaw == 0
}
