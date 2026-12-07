package service

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// fakeServer listens on 127.0.0.1 and, for each connection, sends greeting
// (if any), then reads what the client sends for up to readFor and answers
// with reply(received) if reply is set. It records everything clients sent,
// so tests can check NetRecon never sends more than its probe.
type fakeServer struct {
	greeting []byte
	reply    func(received string) []byte
	readFor  time.Duration

	mu       sync.Mutex
	received []string
}

func (f *fakeServer) start(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (f *fakeServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	if len(f.greeting) > 0 {
		_, _ = c.Write(f.greeting)
	}
	readFor := f.readFor
	if readFor == 0 {
		readFor = 500 * time.Millisecond
	}
	_ = c.SetReadDeadline(time.Now().Add(readFor))
	var got strings.Builder
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		got.WriteString(line)
		if err != nil {
			break
		}
		// A complete probe has arrived: answer it.
		if f.reply != nil && (line == "\r\n" || strings.HasPrefix(line, "PING")) {
			_, _ = c.Write(f.reply(got.String()))
			break
		}
	}
	f.mu.Lock()
	f.received = append(f.received, got.String())
	f.mu.Unlock()
}

func (f *fakeServer) sent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.received, "")
}

var local = models.Target{Host: "127.0.0.1", IP: net.IPv4(127, 0, 0, 1)}

// probeAs makes the random test port behave like a well-known one, so the
// Identifier sends that port's probe.
func probeAs(knownPort int) func(int) string {
	return func(int) string { return DefaultProbe(knownPort) }
}

func TestIdentifyFakeServers(t *testing.T) {
	httpReply := func(received string) []byte {
		if !strings.HasPrefix(received, "HEAD / HTTP/1.0") {
			return []byte("HTTP/1.1 400 Bad Request\r\n\r\n")
		}
		return []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.27.3\r\nConnection: close\r\n\r\n")
	}
	tests := []struct {
		name     string
		server   *fakeServer
		as       int // well-known port whose probe to send
		want     models.Service
		wantSent string
	}{
		{
			name:   "ssh greeting",
			server: &fakeServer{greeting: readFixture(t, "ssh_openssh.txt")},
			as:     22,
			want:   models.Service{Name: "ssh", Product: "OpenSSH", Version: "9.6p1", Confidence: "high"},
		},
		{
			name:   "ftp greeting",
			server: &fakeServer{greeting: readFixture(t, "ftp_vsftpd.txt")},
			as:     21,
			want:   models.Service{Name: "ftp", Product: "vsftpd", Version: "3.0.5", Confidence: "high"},
		},
		{
			name:   "smtp greeting",
			server: &fakeServer{greeting: readFixture(t, "smtp_postfix.txt")},
			as:     25,
			want:   models.Service{Name: "smtp", Product: "Postfix", Confidence: "high"},
		},
		{
			name:   "mysql handshake",
			server: &fakeServer{greeting: readFixture(t, "mysql_8.bin")},
			as:     3306,
			want:   models.Service{Name: "mysql", Product: "MySQL", Version: "8.4.3", Confidence: "high"},
		},
		{
			name:     "http answers HEAD",
			server:   &fakeServer{reply: httpReply},
			as:       80,
			want:     models.Service{Name: "http", Product: "nginx", Version: "1.27.3", Confidence: "high"},
			wantSent: ProbeHTTP,
		},
		{
			name:     "redis answers PING",
			server:   &fakeServer{reply: func(string) []byte { return []byte("+PONG\r\n") }},
			as:       6379,
			want:     models.Service{Name: "redis", Product: "Redis", Confidence: "high"},
			wantSent: ProbeRedis,
		},
		{
			name:     "redis with auth",
			server:   &fakeServer{reply: func(string) []byte { return []byte("-NOAUTH Authentication required.\r\n") }},
			as:       6379,
			want:     models.Service{Name: "redis", Product: "Redis", Confidence: "high"},
			wantSent: ProbeRedis,
		},
		{
			name:   "silent service gets nothing sent",
			server: &fakeServer{},
			as:     40000,
			want:   models.Service{Name: "unknown", Confidence: "low"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			port := tc.server.start(t)
			id := Identifier{Timeout: time.Second, ReadTimeout: 300 * time.Millisecond, ProbeFor: probeAs(tc.as)}
			got := id.Identify(context.Background(), local, port)
			if got.Name != tc.want.Name || got.Product != tc.want.Product ||
				got.Version != tc.want.Version || got.Confidence != tc.want.Confidence {
				t.Errorf("Identify = %+v\nwant     %+v", *got, tc.want)
			}
			// Give the server a moment to record what it received.
			deadline := time.Now().Add(time.Second)
			for tc.server.sent() == "" && tc.wantSent != "" && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if sent := tc.server.sent(); sent != tc.wantSent {
				t.Errorf("client sent %q, want exactly %q", sent, tc.wantSent)
			}
		})
	}
}

func TestIdentifyClosedPortGuesses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	got := Identifier{Timeout: time.Second}.Identify(context.Background(), local, port)
	if got.Confidence != models.ConfidenceLow || got.Banner != "" {
		t.Errorf("Identify on a closed port = %+v, want a low-confidence guess", *got)
	}
}

func TestIdentifyCancelled(t *testing.T) {
	// A server that accepts and never speaks: without cancellation the
	// Identifier would wait the full read timeout.
	port := (&fakeServer{readFor: 5 * time.Second}).start(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	got := Identifier{Timeout: 5 * time.Second, ReadTimeout: 5 * time.Second}.Identify(ctx, local, port)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Identify took %s after cancellation", elapsed)
	}
	if got == nil || got.Confidence != models.ConfidenceLow {
		t.Errorf("Identify = %+v, want a low-confidence guess", got)
	}
}

// TestIdentifyTLS runs identification over an existing connection, as
// tlsinspect does after a handshake; a net.Pipe stands in for the TLS conn.
func TestIdentifyTLS(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	reply := readFixture(t, "http_nginx.txt")
	got := make(chan string, 1)
	go func() {
		defer func() { _ = server.Close() }()
		buf := make([]byte, 64)
		n, _ := server.Read(buf)
		got <- string(buf[:n])
		_, _ = server.Write(reply)
	}()

	svc := Identifier{ReadTimeout: time.Second}.IdentifyTLS(context.Background(), client, 443)
	if sent := <-got; sent != ProbeHTTP {
		t.Errorf("sent %q, want %q", sent, ProbeHTTP)
	}
	if svc.Name != "http" || svc.Product != "nginx" || svc.Version != "1.27.3" {
		t.Errorf("IdentifyTLS = %+v, want nginx 1.27.3", *svc)
	}
}

func TestDefaultTLSProbe(t *testing.T) {
	for port, want := range map[int]string{443: ProbeHTTP, 8443: ProbeHTTP, 993: "", 465: "", 40000: ""} {
		if got := DefaultTLSProbe(port); got != want {
			t.Errorf("DefaultTLSProbe(%d) = %q, want %q", port, got, want)
		}
	}
}

func TestDefaultProbe(t *testing.T) {
	tests := []struct {
		port int
		want string
	}{
		{80, ProbeHTTP}, {8080, ProbeHTTP}, {6379, ProbeRedis},
		{22, ""}, {21, ""}, {25, ""}, {3306, ""}, {443, ""}, {8443, ""}, {40000, ""},
	}
	for _, tc := range tests {
		if got := DefaultProbe(tc.port); got != tc.want {
			t.Errorf("DefaultProbe(%d) = %q, want %q", tc.port, got, tc.want)
		}
	}
}
