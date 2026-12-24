//go:build linux || darwin

package bi2xstandingreader

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

type mark struct {
	Price        fixedpoint.Fixed // exact parser output, never logged or emitted by the CLI
	SourceUnixMS int64
	RawDigest    string
}

var pricePattern = regexp.MustCompile("^(0|[1-9][0-9]{0,10})(\\.[0-9]{1,8})?$")
var millisPattern = regexp.MustCompile("^[1-9][0-9]{12}$")

func parseMark(raw []byte, now time.Time) (mark, error) {
	if len(raw) == 0 || len(raw) > maxFrame || now.IsZero() {
		return mark{}, errReadWithheld
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	h, e := d.Token()
	if e != nil || h != json.Delim('{') {
		return mark{}, errReadWithheld
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		x, e := d.Token()
		k, ok := x.(string)
		if e != nil || !ok || m[k] != nil || len(m) >= 9 {
			return mark{}, errReadWithheld
		}
		var b json.RawMessage
		if d.Decode(&b) != nil {
			return mark{}, errReadWithheld
		}
		m[k] = b
	}
	h, e = d.Token()
	if e != nil || h != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(m) != 9 {
		return mark{}, errReadWithheld
	}
	if string(m["asset"]) != "\"BI2X\"" || string(m["source"]) != "\""+source+"\"" || string(m["quote_asset"]) != "\""+quote+"\"" {
		return mark{}, errReadWithheld
	}
	for _, k := range []string{"change_percent", "high_24h", "low_24h", "quote_volume"} {
		b := m[k]
		if len(b) == 0 || (b[0] != '-' && (b[0] < '0' || b[0] > '9')) {
			return mark{}, errReadWithheld
		}
	}
	if !pricePattern.Match(m["last"]) || !millisPattern.Match(m["timestamp_ms"]) {
		return mark{}, errReadWithheld
	}
	p, e := fixedpoint.FromString(string(m["last"]))
	n, f := strconv.ParseInt(string(m["timestamp_ms"]), 10, 64)
	if e != nil || f != nil || p <= 0 || n > now.UnixMilli() || n+maxMarkAge.Milliseconds() <= now.UnixMilli() {
		return mark{}, errReadWithheld
	}
	return mark{Price: p, SourceUnixMS: n, RawDigest: digest(raw)}, nil
}

func writeRESP(w io.Writer, a ...string) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(a))
	for _, x := range a {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(x), x)
	}
	n, e := w.Write(b.Bytes())
	if e != nil || n != b.Len() {
		return errReadWithheld
	}
	return nil
}

func readOneTLS(ctx context.Context, p policy, c *tls.Config) ([]byte, error) {
	stopAt := time.Now().Add(1800 * time.Millisecond)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(stopAt) {
		stopAt = deadline
	}
	ct, cancel := context.WithDeadline(ctx, stopAt)
	defer cancel()
	var dial net.Dialer
	socket, e := dial.DialContext(ct, "tcp", p.Address)
	if e != nil {
		return nil, errReadWithheld
	}
	defer socket.Close()
	secure := tls.Client(socket, c)
	if secure.SetDeadline(stopAt) != nil || secure.HandshakeContext(ct) != nil {
		return nil, errReadWithheld
	}
	r := bufio.NewReaderSize(secure, 256)
	if writeRESP(secure, "AUTH", p.ReaderUsername, p.ReaderPassword) != nil {
		return nil, errReadWithheld
	}
	line, e := r.ReadSlice('\n')
	if e != nil || string(line) != "+OK\r\n" {
		return nil, errReadWithheld
	}
	// Exact single command/key. Inclusive final index provides one sentinel
	// byte so Redis cannot truncate oversized data into an accepted frame.
	if writeRESP(secure, "GETRANGE", key, "0", strconv.Itoa(maxFrame)) != nil {
		return nil, errReadWithheld
	}
	line, e = r.ReadSlice('\n')
	if e != nil || len(line) < 4 || line[0] != '$' || line[len(line)-2] != '\r' {
		return nil, errReadWithheld
	}
	n, e := strconv.Atoi(string(line[1 : len(line)-2]))
	if e != nil || n < 1 || n > maxFrame || strconv.Itoa(n) != string(line[1:len(line)-2]) {
		return nil, errReadWithheld
	}
	b := make([]byte, n+2)
	if _, e = io.ReadFull(r, b); e != nil || string(b[n:]) != "\r\n" || ct.Err() != nil {
		return nil, errReadWithheld
	}
	return b[:n], nil
}
