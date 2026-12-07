// Package scanner performs TCP connect probes and classifies each port as
// open, closed or filtered. A connect probe completes the full TCP handshake,
// so it needs no admin rights or raw sockets and works the same on Windows
// and Linux.
package scanner

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Reasons explain why a port got its state, in the spirit of Nmap's
// --reason output.
const (
	ReasonSynAck      = "syn-ack"          // handshake completed
	ReasonRefused     = "conn-refused"     // target answered with RST
	ReasonTimeout     = "no-response"      // nothing came back before the timeout
	ReasonHostUnreach = "host-unreachable" // ICMP host unreachable, or no route
	ReasonNetUnreach  = "net-unreachable"  // ICMP network unreachable
	ReasonLocalBlock  = "blocked-locally"  // this machine's firewall or policy refused the connect
	ReasonCancelled   = "cancelled"        // the run was cancelled mid-probe
	ReasonError       = "error"            // anything else; treated as filtered
)

// Prober probes one port on one target.
type Prober interface {
	Probe(ctx context.Context, t models.Target, port int) models.PortResult
}

// TCPProber probes with a full TCP connect.
type TCPProber struct {
	// Timeout bounds each connection attempt. A port that does not answer
	// within it is reported as filtered.
	Timeout time.Duration
}

// Probe dials t.IP:port and closes the connection as soon as it is
// established. It never sends application data.
func (p TCPProber) Probe(ctx context.Context, t models.Target, port int) models.PortResult {
	d := net.Dialer{Timeout: p.Timeout}
	addr := net.JoinHostPort(t.IP.String(), strconv.Itoa(port))

	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	latency := time.Since(start)
	if conn != nil {
		_ = conn.Close()
	}

	state, reason := Classify(ctx, err)
	return models.PortResult{
		Target:  t,
		Port:    port,
		State:   state,
		Reason:  reason,
		Latency: latency,
	}
}

// Classify turns the result of a dial into a port state and reason:
//
//	no error                      -> open      (syn-ack)
//	connection refused (RST)      -> closed    (conn-refused)
//	timeout                       -> filtered  (no-response)
//	host or network unreachable   -> filtered  (host-/net-unreachable)
//	local firewall refused        -> filtered  (blocked-locally)
//	anything else                 -> filtered  (error)
//
// ctx is the probe's context; if it was cancelled the reason is "cancelled"
// so callers can drop the result instead of reporting a false "filtered".
func Classify(ctx context.Context, err error) (state, reason string) {
	switch {
	case err == nil:
		return models.StateOpen, ReasonSynAck
	case errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)):
		return models.StateFiltered, ReasonCancelled
	case isRefused(err):
		return models.StateClosed, ReasonRefused
	case isTimeout(err):
		return models.StateFiltered, ReasonTimeout
	case isHostUnreachable(err):
		return models.StateFiltered, ReasonHostUnreach
	case isNetUnreachable(err):
		return models.StateFiltered, ReasonNetUnreach
	case isBlockedLocally(err):
		return models.StateFiltered, ReasonLocalBlock
	default:
		return models.StateFiltered, ReasonError
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRefused(err error) bool         { return errors.Is(err, errnoConnRefused) }
func isHostUnreachable(err error) bool { return errors.Is(err, errnoHostUnreach) }
func isNetUnreachable(err error) bool  { return errors.Is(err, errnoNetUnreach) }
func isBlockedLocally(err error) bool {
	return errors.Is(err, errnoAccess) || errors.Is(err, errnoPerm)
}
