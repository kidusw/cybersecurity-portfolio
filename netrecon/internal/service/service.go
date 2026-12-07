// Package service identifies what is listening on an open TCP port.
//
// It opens one more connection to the port, sends at most one small, safe
// probe (an HTTP HEAD request on HTTP ports, a Redis PING on the Redis port,
// nothing on any other port), reads up to 1 KiB of whatever comes back and
// matches it against a signature table (see signatures.go). It never sends
// credentials, commands that change state, or anything else.
package service

import (
	"context"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Defaults for Identifier.
const (
	DefaultReadTimeout = 1 * time.Second
	// maxRead is the most bytes read from a service.
	maxRead = 1024
	// grace is how long to keep reading once the first bytes have arrived,
	// to pick up banners that come in more than one packet.
	grace = 150 * time.Millisecond
)

// Probes sent on known ports. Each is the only thing NetRecon ever writes to
// a service.
const (
	ProbeHTTP  = "HEAD / HTTP/1.0\r\n\r\n"
	ProbeRedis = "PING\r\n"
)

// Identifier grabs banners and matches them. The zero value is usable.
type Identifier struct {
	// Timeout bounds the connection attempt (the scan's --timeout).
	Timeout time.Duration
	// ReadTimeout bounds the wait for the first bytes (default 1 s, and
	// never more than Timeout).
	ReadTimeout time.Duration
	// ProbeFor returns what to send on a port before reading; "" sends
	// nothing. Nil means DefaultProbe. Tests use it to put a protocol on a
	// random port.
	ProbeFor func(port int) string
}

// DefaultProbe returns the probe NetRecon sends on a port: HEAD on common
// plain-HTTP ports, PING on 6379, and nothing anywhere else. TLS ports such
// as 443 and 8443 get nothing until TLS inspection handles them.
func DefaultProbe(port int) string {
	switch port {
	case 80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000:
		return ProbeHTTP
	case 6379:
		return ProbeRedis
	}
	return ""
}

// Identify connects to t.IP:port, sends the port's probe if it has one,
// reads the reply and returns the best match. It always returns a Service:
// when nothing can be read the result is a low-confidence guess from the
// port number.
func (id Identifier) Identify(ctx context.Context, t models.Target, port int) *models.Service {
	timeout := id.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	wait := id.ReadTimeout
	if wait <= 0 {
		wait = DefaultReadTimeout
	}
	wait = min(wait, timeout)
	probeFor := id.ProbeFor
	if probeFor == nil {
		probeFor = DefaultProbe
	}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.IP.String(), strconv.Itoa(port)))
	if err != nil {
		return Guess(port)
	}
	defer func() { _ = conn.Close() }()
	// Unblock reads and writes as soon as the run is cancelled.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if probe := probeFor(port); probe != "" {
		_ = conn.SetWriteDeadline(time.Now().Add(wait))
		if _, err := io.WriteString(conn, probe); err != nil {
			return Guess(port)
		}
	}
	return Match(port, readBanner(conn, wait))
}

// readBanner reads until maxRead bytes, EOF, an error, or the deadline. The
// deadline starts at wait and shrinks to grace once the first bytes arrive.
func readBanner(conn net.Conn, wait time.Duration) []byte {
	buf := make([]byte, maxRead)
	n := 0
	deadline := time.Now().Add(wait)
	for n < len(buf) {
		_ = conn.SetReadDeadline(deadline)
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			break
		}
		if m > 0 {
			if g := time.Now().Add(grace); g.Before(deadline) {
				deadline = g
			}
		}
	}
	return buf[:n]
}
