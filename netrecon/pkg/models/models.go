// Package models defines the data types shared across NetRecon: targets,
// port results, services, TLS details, DNS records, findings and scan
// reports. ScanReport is the JSON report schema.
package models

import (
	"net"
	"time"
)

// SchemaVersion is the version of the JSON report schema. It changes when a
// field is renamed or removed, not when one is added.
const SchemaVersion = "1"

// Port states reported in PortResult.State.
const (
	StateOpen     = "open"
	StateClosed   = "closed"
	StateFiltered = "filtered"
)

// Target is one address to scan. Host is the name the user gave (a hostname,
// or the IP itself when an IP or CIDR was given); IP is the address dialed.
type Target struct {
	Host string `json:"host"`
	IP   net.IP `json:"ip"`
}

// String returns "host (ip)", or just the IP when Host is the IP itself.
func (t Target) String() string {
	ip := t.IP.String()
	if t.Host == "" || t.Host == ip {
		return ip
	}
	return t.Host + " (" + ip + ")"
}

// PortResult is the outcome of probing one port on one target.
type PortResult struct {
	Target
	Port    int           `json:"port"`
	State   string        `json:"state"`
	Reason  string        `json:"reason"`
	Latency time.Duration `json:"latency_ns"`
	Service *Service      `json:"service,omitempty"`
	TLS     *TLSInfo      `json:"tls,omitempty"`
}

// HostSummary says whether a target answered at all. A host is reachable if
// any probed port was open or closed: both mean something replied.
type HostSummary struct {
	Target
	Reachable bool `json:"reachable"`
	Open      int  `json:"open"`
	Closed    int  `json:"closed"`
	Filtered  int  `json:"filtered"`
}

// Confidence levels reported in Service.Confidence.
const (
	ConfidenceHigh   = "high"   // a protocol-specific signature matched
	ConfidenceMedium = "medium" // the protocol matched but the product did not, or only a port hint agreed
	ConfidenceLow    = "low"    // a guess from the port number alone
)

// Service describes what was identified listening on an open port.
type Service struct {
	Name       string `json:"name"`
	Product    string `json:"product,omitempty"`
	Version    string `json:"version,omitempty"`
	Banner     string `json:"banner,omitempty"`
	Confidence string `json:"confidence"`
}

// TLSInfo describes the TLS handshake and leaf certificate of a port.
//
// Verified says whether the chain leads to a trusted root at a time inside
// the leaf's validity period (so an expired but otherwise good certificate
// still verifies; Expired reports that separately). HostnameMatch is set only
// when the target was given as a hostname.
type TLSInfo struct {
	Version            string    `json:"version"`
	CipherSuite        string    `json:"cipher_suite"`
	ServerName         string    `json:"server_name,omitempty"` // SNI sent, if any
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SANs               []string  `json:"sans,omitempty"`
	SerialNumber       string    `json:"serial_number"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKey          string    `json:"public_key"` // e.g. "RSA 2048", "ECDSA P-256"
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SelfSigned         bool      `json:"self_signed"`
	Expired            bool      `json:"expired"`
	Verified           bool      `json:"verified"`
	VerifyError        string    `json:"verify_error,omitempty"`
	HostnameMatch      *bool     `json:"hostname_match,omitempty"`
}

// Finding severities, most severe first.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityInfo   = "info"
)

// DNSRecord is one DNS answer. Name is the name or address that was
// queried when it differs from the report key: for PTR records it is the IP
// address that was looked up.
type DNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	Value string `json:"value"`
}

// Finding is a notable observation, such as an expired certificate.
type Finding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Target   string `json:"target"`
	Port     int    `json:"port,omitempty"`
}

// ScanReport is the complete result of one run and the JSON report schema.
type ScanReport struct {
	SchemaVersion string                 `json:"schema_version"`
	Tool          string                 `json:"tool"`
	Version       string                 `json:"version"`
	StartedAt     time.Time              `json:"started_at"`
	FinishedAt    time.Time              `json:"finished_at"`
	Interrupted   bool                   `json:"interrupted,omitempty"`
	Scope         []string               `json:"scope"`
	Ports         string                 `json:"ports"`
	Hosts         []HostSummary          `json:"hosts"`
	Results       []PortResult           `json:"results"`
	DNS           map[string][]DNSRecord `json:"dns,omitempty"`
	Findings      []Finding              `json:"findings"`
}
