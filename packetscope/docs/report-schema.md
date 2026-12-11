# JSON report schema

`packetscope analyze capture.pcap --json report.json` writes one JSON object: the `Report` model in `src/packetscope/models.py`, serialized by Pydantic. The HTML report is rendered from the same object, so the two always agree.

**Versioning.** `schema_version` is a string, currently `"1"`. It changes when a field is removed or renamed, or its meaning changes; new fields can appear without a version change, so readers should ignore fields they do not know. `tests/golden/cleartext_logins.json` pins the exact output for one test capture, so any change to the schema shows up in review.

**Conventions.** Times are ISO 8601 in UTC. Byte counts are bytes on the wire. Text from the capture (host names, HTTP Hosts, TLS server names, DNS names) is passed through as data, with control characters escaped as `\xNN`; credentials are masked before they are stored (`ad***`, `****`).

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Report format version, `"1"` |
| `tool` | string | Always `"packetscope"` |
| `tool_version` | string | PacketScope version that wrote the report |
| `generated_at` | time | When the report was written |
| `capture` | object | The capture file (below) |
| `finding_counts` | object | Findings per severity: `critical`, `high`, `medium`, `low`, `info`, each a number |
| `findings` | array | Findings, most severe first (below) |
| `protocols` | array | `protocol`, `packets`, `bytes`, `packet_share`, `byte_share` (0 to 1) per protocol |
| `applications` | object | What the payloads showed: `dns_queries`, `dns_responses`, `dns_nxdomain`, `dns_undecodable`, `http_requests`, `tls_client_hellos`, `tls_with_sni`, `ftp_commands` |
| `connection_states` | object | TCP flows per state: `established`, `closed`, `reset`, `rejected`, `unanswered`, `midstream` |
| `flows_total` | number | All flows in the capture (the CSV export lists every one) |
| `top_talkers` | array | `address`, `packets_sent`, `packets_received`, `bytes_sent`, `bytes_received`, `peers`, largest first |
| `top_flows` | array | `proto`, `client`, `client_port`, `server`, `server_port`, `app` (from the payload), `service` (from the port), `state`, `name` (TLS server name or HTTP Host), `packets`, `bytes`, `duration_s` |
| `dns_hosts` | array | Per DNS client: `client`, `queries`, `peak_per_minute`, `answered`, `nxdomain`, `nxdomain_rate` (null below 10 answers), `unique_names`, `max_label_len` |
| `dns_domains` | array | Per parent domain: `parent`, `queries`, `unique_subdomains`, `clients`, `nxdomain`, `max_label_len`, `mean_entropy` (bits per character, null when no label is 16+ characters), `top_qtype`, `reverse` |
| `rare_tlds` | array | `tld`, `queries`, `names`, `clients` for queried TLDs on the rare-TLD list |
| `rules` | object | Rule ID to the settings it ran with (`enabled`, `severity` and its thresholds), so a report can be reproduced |

The `--top N` option (default 10) sets the length of `top_talkers`, `top_flows`, `dns_hosts` and `dns_domains`.

## `capture`

| Field | Type | Meaning |
|---|---|---|
| `file_name` | string | File name only. The full path is left out because reports are shared and a path can name a user or a case |
| `sha256` | string | SHA-256 of the file, tying the report to the exact capture |
| `format` | string | `pcap` or `pcapng` |
| `size_bytes` | number | File size |
| `link_types` | array | e.g. `["ethernet"]` |
| `packets`, `wire_bytes` | number | Packets read and their bytes on the wire |
| `malformed` | number | Packets whose headers could not be decoded; `malformed_reasons` counts them by reason |
| `first_seen`, `last_seen` | time or null | First and last packet |
| `duration_s` | number | Seconds between them |
| `truncated` | boolean | The file ends in the middle of a packet; everything before was analyzed |

## `findings[]`

| Field | Type | Meaning |
|---|---|---|
| `rule_id` | string | e.g. `PS-PORT-SCAN` (`docs/detections.md`) |
| `title` | string | Short name of what was found |
| `severity` | string | `critical`, `high`, `medium`, `low` or `info` |
| `explanation` | string | One paragraph with the measured numbers and the thresholds they crossed |
| `evidence` | object | Rule-specific facts: hosts, ports, counts, `first_seen` and `last_seen`, examples. Every finding of one rule has the same keys; `docs/detections.md` lists them |
| `references` | array | `framework` (`MITRE ATT&CK` or `CWE`), `id`, `url` |
