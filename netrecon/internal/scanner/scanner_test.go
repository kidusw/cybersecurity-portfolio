package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// dialErr wraps an errno the way the net package does for a failed dial.
func dialErr(errno error) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errno)}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassify(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name       string
		ctx        context.Context
		err        error
		wantState  string
		wantReason string
	}{
		{"connected", context.Background(), nil, models.StateOpen, ReasonSynAck},
		{"refused", context.Background(), dialErr(errnoConnRefused), models.StateClosed, ReasonRefused},
		{"dial timeout", context.Background(), &net.OpError{Op: "dial", Err: timeoutErr{}}, models.StateFiltered, ReasonTimeout},
		{"deadline exceeded", context.Background(), fmt.Errorf("dial: %w", context.DeadlineExceeded), models.StateFiltered, ReasonTimeout},
		{"os deadline", context.Background(), os.ErrDeadlineExceeded, models.StateFiltered, ReasonTimeout},
		{"host unreachable", context.Background(), dialErr(errnoHostUnreach), models.StateFiltered, ReasonHostUnreach},
		{"network unreachable", context.Background(), dialErr(errnoNetUnreach), models.StateFiltered, ReasonNetUnreach},
		{"blocked by local firewall", context.Background(), dialErr(errnoAccess), models.StateFiltered, ReasonLocalBlock},
		{"other error", context.Background(), errors.New("something odd"), models.StateFiltered, ReasonError},
		{"cancelled error", context.Background(), fmt.Errorf("dial: %w", context.Canceled), models.StateFiltered, ReasonCancelled},
		{"cancelled context", cancelled, dialErr(errnoConnRefused), models.StateFiltered, ReasonCancelled},
		{"cancelled context but connected", cancelled, nil, models.StateOpen, ReasonSynAck},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state, reason := Classify(tc.ctx, tc.err)
			if state != tc.wantState || reason != tc.wantReason {
				t.Errorf("Classify(%v) = (%s, %s), want (%s, %s)", tc.err, state, reason, tc.wantState, tc.wantReason)
			}
		})
	}
}

func localTarget() models.Target {
	return models.Target{Host: "127.0.0.1", IP: net.IPv4(127, 0, 0, 1)}
}

// TestProbeOpenPort opens a real listener inside the test and expects the
// scanner to find it open.
func TestProbeOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	r := TCPProber{Timeout: 2 * time.Second}.Probe(context.Background(), localTarget(), port)
	if r.State != models.StateOpen || r.Reason != ReasonSynAck {
		t.Fatalf("port %d: got %s (%s), want open (syn-ack)", port, r.State, r.Reason)
	}
	if r.Port != port || !r.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("result fields not filled in: %+v", r)
	}
}

// TestProbeClosedPort grabs a free port, releases it and expects the
// scanner to see the RST and report it closed.
func TestProbeClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	// Generous timeout: some Windows setups retry a refused connect for ~2 s.
	r := TCPProber{Timeout: 5 * time.Second}.Probe(context.Background(), localTarget(), port)
	if r.State != models.StateClosed || r.Reason != ReasonRefused {
		t.Fatalf("port %d: got %s (%s), want closed (conn-refused)", port, r.State, r.Reason)
	}
}

func TestProbeIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available:", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	target := models.Target{Host: "::1", IP: net.IPv6loopback}
	r := TCPProber{Timeout: 2 * time.Second}.Probe(context.Background(), target, port)
	if r.State != models.StateOpen {
		t.Fatalf("[::1]:%d: got %s (%s), want open", port, r.State, r.Reason)
	}
}

func TestProbeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := TCPProber{Timeout: 2 * time.Second}.Probe(ctx, localTarget(), 9)
	if r.Reason != ReasonCancelled {
		t.Fatalf("got %s (%s), want reason cancelled", r.State, r.Reason)
	}
}
