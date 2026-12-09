# How a TCP connect scan works, and what "filtered" really means

*A write-up from building [NetRecon](../netrecon/), a concurrent network reconnaissance tool in Go. Kidus Workneh Abebe, December 2026.*

A port scanner looks like the simplest security tool there is: try a port, see if it answers. Building one shows that almost all of the difficulty is in the answers that *don't* come back. This write-up covers what a TCP connect scan sends, how the operating system's reply turns into "open", "closed" or "filtered", why "filtered" is a family of different situations, and how concurrency, rate and timeout trade speed against accuracy. The figures come from timed runs against NetRecon's Docker lab, not from theory alone.

## The handshake, and what `connect()` tells you

TCP opens a connection with a three-way handshake (RFC 9293):

```
scanner                      target
   │ ── SYN ─────────────────► │   "I want to talk to port 80"
   │ ◄──────────────── SYN-ACK │   port open: a program is listening
   │ ── ACK ─────────────────► │   connection established
   │ ── FIN ─────────────────► │   NetRecon closes at once, sends no data
```

If nothing listens on the port, the target's kernel answers the SYN with a **RST** instead. If a firewall sits in between, it may silently **drop** the SYN, or answer with an **ICMP "unreachable"** message.

A *connect scan* asks the operating system to do the whole handshake through the normal sockets API (`net.Dialer.DialContext` in Go) and reads the result from the error it gets back. The alternative, a *SYN scan* (Nmap's `-sS`), crafts the SYN itself and never completes the handshake. That needs raw sockets: root on Linux, Npcap and administrator rights on Windows. NetRecon uses connect scanning on purpose. It runs as an ordinary user, behaves the same on Windows and Linux, and fits a container that runs as non-root with no added capabilities. The price is visibility: every open port sees a completed connection, which the listening application may log. For authorized testing, that is arguably a feature.

## From error codes to port states

Everything NetRecon reports comes from one function, `scanner.Classify`, which maps the dial result to a state and a *reason*, in the spirit of Nmap's `--reason`:

| What happened on the wire | What `connect()` returns | NetRecon state | Reason |
|---|---|---|---|
| SYN-ACK | success | `open` | `syn-ack` |
| RST | `ECONNREFUSED` (Linux), `WSAECONNREFUSED` 10061 (Windows) | `closed` | `conn-refused` |
| Nothing before the timeout | timeout | `filtered` | `no-response` |
| ICMP host unreachable, or no ARP answer on the local subnet | `EHOSTUNREACH` / `WSAEHOSTUNREACH` 10065 | `filtered` | `host-unreachable` |
| ICMP network unreachable | `ENETUNREACH` / `WSAENETUNREACH` 10051 | `filtered` | `net-unreachable` |
| *This* machine's firewall or policy refused | `EACCES`/`EPERM` / `WSAEACCES` 10013 | `filtered` | `blocked-locally` |
| Anything else | other errors | `filtered` | `error` |

One implementation detail cost real debugging time. On Windows, Go's `syscall.ECONNREFUSED` and its siblings are placeholder values that never equal what `connectex` returns. Code written as `errors.Is(err, syscall.ECONNREFUSED)` passes every test on Linux and then reports every closed port on Windows as "filtered". NetRecon matches the Winsock numbers explicitly in a Windows-only file (`internal/scanner/errno_windows.go`), and CI runs the tests on both systems.

### The rule that matters: "filtered" means "I did not find out"

`open` and `closed` are both *answers*: a closed port proves the host is up and reachable. `filtered` is the absence of an answer, and it has several different causes. NetRecon keeps the reason so a reader can tell them apart, and it never upgrades "no answer" to "closed". A host counts as reachable only if at least one port answered `open` or `closed`.

## What the lab showed

NetRecon's lab is a Docker network (172.28.0.0/24, internal only) with nginx at 172.28.0.10 and nothing at 172.28.0.50. The scanner runs in a container on the same network. Scanning five ports on each with a 2-second timeout:

| Target | Port | State | Reason | Time |
|---|---|---|---|---|
| 172.28.0.10 | 80, 443, 8443 | open | syn-ack | 0.2 to 0.5 ms |
| 172.28.0.10 | 81, 9999 | closed | conn-refused | about 0.2 ms |
| 172.28.0.50 | all five | filtered | no-response | 2.00 s each |

An answered port costs a fraction of a millisecond, and an unanswered one costs the whole timeout. That asymmetry drives everything in the next section.

### Same dead host, two different reasons

Scanning 200 ports on another empty address, 172.28.0.51, with 10 workers gave a surprise: **100 ports `no-response` after 2.00 s and 100 ports `host-unreachable` after 1.07 s**, alternating in batches of ten.

The cause is ARP. 172.28.0.51 is on the scanner's own subnet, so before any SYN can be sent the kernel must find its MAC address. Linux sends three ARP requests one second apart, so it gives up after about three seconds. When it gives up, every connect still waiting for that neighbour fails at once with `EHOSTUNREACH`:

- The first batch of ten connects starts at 0 s and hits NetRecon's 2 s timeout while ARP is still trying: `no-response`.
- The second batch starts at 2 s. ARP gives up at about 3 s, 1.07 s into the batch: `host-unreachable`.
- After a failed entry expires, the cycle starts again.

The total was 100 × 2 s / 10 + 100 × 1.07 s / 10 ≈ **30.7 s**, which is what was measured, against the 40 s a naive estimate gives. Both results are correctly `filtered`. The reason text depends on *when* each probe happened to run, which is a good reminder to read reasons as clues, not verdicts.

### When your own machine is the firewall

On the Windows 11 PC NetRecon was developed on, a scan of 127.0.0.1 gives:

| Port | State | Reason |
|---|---|---|
| 135 (RPC), 445 (SMB) | open | syn-ack |
| 9, 139 | closed | conn-refused |
| **137 (NetBIOS)** | **filtered** | **blocked-locally** |

Port 137 never reaches the network stack's "nothing listening" path. Windows refuses the connect locally with `WSAEACCES`. Without a separate reason, that port would read as "something between us dropped the packet", which is wrong: nothing left the machine. This is why `blocked-locally` exists, and why a scan should be interpreted with knowledge of the machine it ran *from*, not only the one it targeted.

## Speed: concurrency, rate and timeout

NetRecon has three controls: `--concurrency` (how many connects are in flight at once, default 100), `--rate` (how many new connects may start per second, default 50, enforced by one shared token bucket) and `--timeout` (how long each connect may take, default 2 s). A rough model of a scan's duration is the larger of two limits, plus one final timeout for the last probes:

```
time ≈ max( ports / rate ,  filtered_ports × timeout / concurrency )  (+ timeout)
```

Timed in the lab:

| Target | Ports | Timeout | Concurrency | Rate | Measured | Which limit applied |
|---|---|---|---|---|---|---|
| empty address (all filtered) | 200 | 2 s | 100 | 50/s | 6.0 s | rate: 200/50 = 4 s, plus the last 2 s timeout |
| empty address | 200 | 2 s | 10 | 1000/s | 30.7 s | concurrency (with the ARP effect above) |
| empty address | 200 | 0.5 s | 10 | 1000/s | 10.0 s | concurrency: 200 × 0.5 / 10 |
| empty address | 200 | 2 s | 400 | 1000/s | 2.2 s | everything in flight at once: one timeout |
| nginx (998 closed, 2 open) | 1000 | 2 s | 100 | 50/s | 20.0 s | rate: 1000/50 |
| nginx | 1000 | 2 s | 100 | 1000/s | 1.0 s | rate: 1000/1000 |
| nginx | 1000 | 2 s | **1** | 1000/s | 1.0 s | rate: closed ports answer in 0.2 ms, so one worker keeps up |

Three lessons:

- **Hosts that answer are cheap.** Against a responsive host, concurrency hardly matters: a single worker scanned 1000 ports in a second because RSTs come back in microseconds. The rate limit is the only brake.
- **Firewalls make scans slow, not fast.** Every dropped SYN holds a worker for the full timeout. On a heavily filtered network the timeout divided by concurrency is the whole story.
- **The rate limit is a politeness setting, and it dominates by design.** NetRecon's default of 50 new connections per second means 1000 ports take at least 20 seconds whatever else you set. That is the point: it caps the load on the target and on the network between, and one limiter covers port probes, banner grabs and TLS handshakes alike.

## Accuracy: what you lose by going faster

Speed settings change results, not just duration. Each one fails in a specific way:

- **A timeout that is too short turns open ports into "filtered".** The timeout must cover a full round trip, *including a retransmission*. If the first SYN or SYN-ACK is lost, Linux resends after its initial retransmission timeout of one second (the value RFC 6298 recommends). A 500 ms timeout makes a single lost packet look like a firewall. A 2 s default survives one retransmission on a normal network, and a slow WAN or a busy server needs more. The lab network has no added delay, so this effect is not in the table above. It is the main reason not to tune the timeout down just because a lab scan finished quickly.
- **Concurrency and rate that are too high make the network lie.** Stateful firewalls, IDS/IPS and SYN-flood protection rate-limit new connections. Past their threshold they drop SYNs, and dropped SYNs become `filtered`. Your own NAT router's connection table can overflow the same way. A scan at 1000 connections per second can report fewer open ports than the same scan at 50.
- **Fast scans are loud.** A burst of SYNs to sequential ports from one source is the textbook signature IDS rules look for. Rate limiting doesn't hide a connect scan (every open port completes a handshake the application can log), but it keeps the scan from looking like an attack on availability.
- **Cancellation must not invent results.** When the operator presses Ctrl-C, in-flight dials fail with a cancellation error. Classifying those as `filtered` would quietly corrupt the report. NetRecon gives them the reason `cancelled` and drops them, and writes the partial report marked as interrupted.

The defaults (2 s, 100 workers, 50 per second) are deliberately conservative: correct on a normal network and gentle on the target, at the cost of minutes on large ranges. Going faster is a decision to accept more `filtered` results that might really be `open`.

## What a defender sees

From the target's side, a connect scan is easy to spot: many SYNs from one address to many ports in a short time, a completed handshake followed by an immediate close on every open port, and RSTs from the closed ones. Application logs show connections that sent nothing. That pattern is what a network-analysis tool should flag, and detecting a NetRecon scan in a packet capture is planned as the demo for the next tool in this portfolio, PacketScope.

## References

- [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293): Transmission Control Protocol, including connection establishment and RST handling
- [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298): Computing TCP's Retransmission Timer (initial RTO of one second)
- [RFC 792](https://www.rfc-editor.org/rfc/rfc792): Internet Control Message Protocol (destination unreachable)
- [Nmap: port scanning basics](https://nmap.org/book/man-port-scanning-basics.html) and [TCP connect scan](https://nmap.org/book/scan-methods-connect-scan.html)
- [Windows Sockets error codes](https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2)
- NetRecon's [design notes](../netrecon/docs/design.md) (port state classification, concurrency model) and [threat model](../netrecon/docs/threat-model.md)
