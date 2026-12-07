# NetRecon JSON report schema (version 1)

`netrecon scan` writes one JSON object per run (`--format json`, the default). It is the source of truth: the HTML report is rendered from it (`netrecon report --input scan.json`). The Go types are in [`pkg/models`](../pkg/models/models.go); a full example is in [`testdata/report_golden.json`](../testdata/report_golden.json), and a real lab scan in [`examples/lab-report.json`](../examples/lab-report.json).

## Stability rules

- `schema_version` changes when a field is **renamed, removed or changes meaning or type**. Consumers should check it.
- Adding a field does **not** change the version. Ignore fields you do not know.
- Lists are always arrays, never `null` (`scope`, `hosts`, `results`, `findings`). Optional objects and fields are omitted when empty.
- A test (`internal/reporter`, `TestJSONMatchesGolden`) fails on any change to the encoded form, so a schema change cannot happen by accident.
- Every string that came from a scanned host (banners, certificate fields, DNS values) has had control characters removed and is length-capped, but it is still untrusted text: escape it before showing it in HTML or a terminal.

## Top level

| Field | Type | Notes |
|---|---|---|
| `schema_version` | string | `"1"` |
| `tool` | string | `"netrecon"` |
| `version` | string | NetRecon version, e.g. `"v1.0.0"` |
| `started_at`, `finished_at` | string | RFC 3339 UTC timestamps |
| `interrupted` | bool | Present and `true` only when the run was cancelled (Ctrl-C); the report is partial |
| `scope` | string[] | Allow-list entries from the scope file |
| `ports` | string | The `--ports` value as given |
| `hosts` | Host[] | One per target, in target order |
| `results` | PortResult[] | Open ports (all ports with `--all`), sorted by target order then port |
| `dns` | object | Hostname → DNSRecord[]; omitted when no hostname targets were looked up |
| `findings` | Finding[] | Sorted by target order, port, then ID |

## Host

| Field | Type | Notes |
|---|---|---|
| `host` | string | Name as given (the IP itself for IP and CIDR targets) |
| `ip` | string | Address scanned |
| `reachable` | bool | Any port answered (open or closed) |
| `open`, `closed`, `filtered` | int | Counts over every probed port, even with `--all` off |

## PortResult

| Field | Type | Notes |
|---|---|---|
| `host`, `ip` | string | As in Host |
| `port` | int | |
| `state` | string | `open`, `closed` or `filtered` |
| `reason` | string | `syn-ack`, `conn-refused`, `no-response`, `host-unreachable`, `net-unreachable`, `blocked-locally`, `error` |
| `latency_ns` | int | Handshake time in nanoseconds |
| `service` | Service | Open ports only, unless `--no-service` |
| `tls` | TLSInfo | Ports that completed a TLS handshake, unless `--no-tls` |

## Service

| Field | Type | Notes |
|---|---|---|
| `name` | string | `ssh`, `ftp`, `smtp`, `http`, `https`, `redis`, `mysql`, `tls`, a port-number guess such as `msrpc`, or `unknown` |
| `product`, `version` | string | When the banner names them, e.g. `nginx` / `1.27.5` |
| `banner` | string | Sanitized, at most 256 bytes (plus `...`) |
| `confidence` | string | `high` (signature matched), `medium` (protocol or port hint only), `low` (port-number guess) |

## TLSInfo

| Field | Type | Notes |
|---|---|---|
| `version` | string | e.g. `TLS 1.3` |
| `cipher_suite` | string | e.g. `TLS_AES_128_GCM_SHA256` |
| `server_name` | string | SNI sent (hostname targets only) |
| `subject`, `issuer` | string | Distinguished names of the leaf certificate |
| `sans` | string[] | DNS names and IP addresses |
| `serial_number` | string | Hexadecimal |
| `signature_algorithm` | string | e.g. `SHA256-RSA` |
| `public_key` | string | e.g. `RSA 2048`, `ECDSA P-256`, `Ed25519` |
| `not_before`, `not_after` | string | RFC 3339 UTC |
| `self_signed`, `expired` | bool | |
| `verified` | bool | Chain reaches a trusted root (checked at a time inside the certificate's validity) |
| `verify_error` | string | Why verification failed |
| `hostname_match` | bool | Present only for hostname targets |

## DNSRecord

| Field | Type | Notes |
|---|---|---|
| `type` | string | `A`, `AAAA`, `MX`, `NS`, `TXT`, `PTR` |
| `name` | string | For `PTR`: the address that was looked up |
| `value` | string | MX values are `"<preference> <host>"` |

## Finding

| Field | Type | Notes |
|---|---|---|
| `id` | string | Stable identifier, e.g. `TLS-EXPIRED` (see [design.md](design.md#tls-inspection)) |
| `title` | string | One line |
| `severity` | string | `high`, `medium`, `low`, `info` |
| `detail` | string | One or two sentences |
| `target` | string | `host (ip)` or `ip` |
| `port` | int | Omitted when the finding is not about a port |
