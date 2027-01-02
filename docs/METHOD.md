# Method

This page documents how the accounting works and how each detector decides, so a reader can check
the tool instead of trusting it.

## 1. Byte accounting

Every byte of the capture file lands in exactly one bucket.

**File-level.** A capture file is a container: a global header, per-record headers, block headers
and padding, packet bytes, and sometimes trailing bytes or blocks we skip. `CaptureStats` counts
each and prints the difference between their sum and the file size. That difference is zero on
every capture in `docs/MEASUREMENTS.md`; if it is not zero the report says so in red.

**Packet-level.** Each captured packet is decoded layer by layer and every byte is classified:

| class | meaning |
| --- | --- |
| `header` | a protocol header we decoded (Ethernet, IP, TCP, TLS record header, ...) |
| `inspected` | payload an application parser actually read (DNS questions, HTTP head and body, TLS handshake, ...) |
| `encrypted` | payload that is encrypted by design: TLS application data, ESP, SSH after the banner, QUIC |
| `unread` | payload no parser read, always with a reason |

The classes must sum to the packet bytes. `tests/test_sakshi.py` asserts it on every fixture, and
the JSON report carries `coverage.reconciled`.

**Unread reasons are grouped.** `gap` reasons are blind spots: `no_parser_for_tcp_stream`,
`unknown_ip_protocol`, `stream_head_missing`, `ip_fragment_incomplete`, `stream_analysis_limit`,
`parser_error` and friends. `opaque` reasons name traffic that carries no further parseable
structure, such as `icmp_data`, `ethernet_padding` or `quic_encrypted`. The report shows both, and
the headline "uninspected" number counts only `gap` bytes.

**Bytes the capture never held are not unread.** Two kinds exist and both are reported separately:
snaplen truncation (`origlen > caplen`) and TCP gaps (sequence space the capture never contained,
counted as `stream_gap_bytes`). Neither is ever added to `inspected`.

**A direction nothing read is described, even when the other side parsed.** A capture that
starts mid-download has its request line in one direction and the file in the other, and the
byte-level shape and the magic-to-trailer carve are decided per direction rather than per
stream, so the side that carried the file is described instead of left with a reason and no
measurement. On `id1-cn_packet-injection.pcap` that side is a 30,720-byte response body: entropy
6.88 bits per byte over the whole window, one 18-byte block repeated 107 times from offset 1443
at stride 1. A shape is a lead and claims no inspected bytes; across all 28 corpus captures the
change moves no byte between the classes. The size of this gain is shown on one capture only,
because it is the only capture in the corpus with a large one-sided silent direction: the same
path is exercised by the repository fixture and, at one byte, by `2026-08-10-traffic.pcap`.

**A stream no parser reads is not necessarily structureless.** Where a direction frames, the
shape names the grammar and counts the messages: each message's length written in ASCII decimal,
ended by a NUL, then that many bytes - accepted only when it consumes every byte of the direction
with no remainder and at least two non-empty messages. On
`2026-09-08-XWorm-post-infection-traffic.pcap` both directions of the port 7007 stream frame that
way: 49 messages client to server and 34 server to client, no byte left over in either, and the
greatest common divisor of the payload lengths is 16 in both, which is a fact about the payloads
and not a decode of them. No protocol name is claimed and no payload byte is called inspected;
400 random directions of the same two sizes frame under no grammar.

**Resource limits are reported, not hidden.** Stream buffers are capped per direction and in total;
when a cap bites, the bytes are reported as `stream_buffer_cap`. When the TLS/HTTP parser stops at
its parse limit, the remainder is `stream_analysis_limit`. When a parser raises, the stream's bytes
become `parser_error` and the exception is listed in the report's notes.

## 2. Reassembly

TCP streams are reassembled per direction with sequence tracking. A segment that starts beyond the
next expected sequence creates a gap: the missing byte count is recorded and the gap is reported.
Overlapping segments are counted as retransmitted bytes. IPv4 fragments are reassembled with a
bounded table; fragments that never complete are reported as `ip_fragment_incomplete` with the
datagram key and the packets that held them. IPv6 fragments are not reassembled and are reported
as such.

## 3. Detectors

All thresholds are named constants in `sakshi/detect.py` and repeated here.
`scripts/check_method_thresholds.py` reads this document and fails when a number published below
is not the number the code applies, in either direction. None of them is a verdict; each finding
lists the evidence that produced it.

**DGA-like domains.** Features are computed on the registrable label (the label immediately before
the public suffix part we can see), not on subdomains, because generators produce the domain itself
while CDN and sharding tokens produce random-looking subdomains under real domains.

| feature | weight |
| --- | --- |
| label length >= 12 | +0.18 |
| label length >= 20 | +0.10 |
| entropy >= 3.6 bits | +0.22 |
| digit ratio >= 0.15 | +0.16 |
| consonant run >= 4 | +0.18 |
| vowel ratio <= 0.2 | +0.14 |
| no vowels at all | +0.08 |
| digits with almost no vowels (digit ratio >= 0.15 and vowel ratio <= 0.1) | +0.25 |
| hex-looking label, length >= 10 | +0.12 |
| each hyphen | -0.10 |

A domain is reported only if the score is >= 0.60 **and** at least one strong indicator is present
(digit ratio >= 0.2, vowel ratio <= 0.18, consonant run >= 5, or entropy >= 3.95) **and** the label
is at least 10 characters. The gate exists because a long name alone flags things like
`cloudflareinsights`; requiring a strong indicator trades recall for precision, and the trade is
stated rather than hidden.

**DNS tunnelling shape.** At least 12 unique names under one parent domain, plus either 6 queries
with labels of 25+ characters or 6 TXT/NULL/ANY queries. High severity when 30+ unique names and
10+ TXT or 20+ long labels.

**DNS failure burst.** 15 or more distinct names answered NXDOMAIN in the capture.

**Beaconing.** Connections are grouped by (source, destination, port, protocol). A group needs at
least 6 starts and 5 inter-arrival deltas with a mean of at least 2 seconds. The coefficient of
variation (population stdev / mean) must be <= 0.35; high severity at <= 0.15 with 10+ connections.
The report lists the mean interval, the spread, and the connection times.

**Port scans and host sweeps.** SYN-only flows with no payload, grouped by source, evaluated over a
60-second sliding window: 20+ distinct ports or 20+ distinct hosts.

**Cleartext credentials.** HTTP Basic auth (decoded), form posts with a password field, FTP
USER/PASS, SMTP AUTH LOGIN/PLAIN, POP3/IMAP USER/PASS and LOGIN, and Telnet login prompts. SNMP
v1/v2c community strings are reported separately, with the well-known defaults called out.

**Files.** Objects carried over cleartext HTTP are identified by magic bytes, hashed (SHA-256 and
MD5) and reported. Executables are high severity when downloaded; archives are medium.

**Bare IPs.** HTTP to a public IP literal is a low-severity observation. Private, loopback,
link-local and multicast addresses are excluded by design, so `172.16.x.x` traffic does not raise
one.

## 4. Measurement method

`bench/measure.py` runs eight real captures. For the six malware captures it reads the published
answer file from malware-traffic-analysis.net, extracts domains, IPs and SHA-256 hashes, and then
checks each indicator twice:

1. **Present in the capture?** A raw byte search of the file for the domain string, or the packed
   four bytes of the IP. This is independent of the parser, so an indicator that only exists inside
   encrypted payload is excluded rather than counted as a miss.
2. **Surfaced by the report?** The indicator appears in a DNS question or answer, a TLS server name
   or certificate SAN, an HTTP host or target, a carved file URL, or a finding row.

Full URLs get the same treatment and their own file, `bench/url-recall.json`, because a URL is two
observables and scoring it as one string would count every HTTPS URL as missing: the host is checked
in the capture bytes and the path is not, since a path inside TLS is not in the capture at all. A URL
whose host is in the capture and which the report never names is the one failure this measurement
exists to catch, and `scripts/check_url_recall.py` refuses that file if it records one.

Findings are adjudicated by hand against the same published answers, and every verdict with its
basis is in `docs/MEASUREMENTS.md`. Where the published answer neither confirms nor denies a
finding, it is recorded as `undetermined` rather than counted as a win.
