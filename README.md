<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/sakshi/main/docs/img/sakshi-header.svg" alt="sakshi: 177,737 packets across 8 captures, 38 of 38 indicators surfaced, 6.36% of the Modbus capture inspected" width="940"></p>

<p align="center">
  <a href="https://samrudh2006.github.io/sakshi/">site</a> &nbsp;·&nbsp;
  <a href="https://github.com/Samrudh2006/sakshi/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/Samrudh2006/sakshi/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="dependencies" src="https://img.shields.io/badge/dependencies-none-brightgreen">
</p>

# sakshi

**[Live page: samrudh2006.github.io/sakshi](https://samrudh2006.github.io/sakshi/)** &nbsp;·&nbsp; runs in the browser, no install, no account, no key


**A packet capture witness.** Drop a `.pcap` in, get one ranked page of findings, and an exact
account of every byte the tool could *not* read. Every finding cites the packets it came from.

### Try it now

**<https://samrudh2006.github.io/sakshi/>** - the analyser runs in the tab. Drop your own `.pcap` or `.pcapng` on the console and every number on the page is computed from your bytes; two real captures are carried in the page if you have none to hand. No install, no account, no key.

### Screenshots

| The page, with the coverage box on a real capture | What it found, and what it could not read |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Samrudh2006/sakshi/main/docs/img/sakshi-hero-1440.png" alt="sakshi landing page at 1440, showing the coverage command output" width="640"> | <img src="https://raw.githubusercontent.com/Samrudh2006/sakshi/main/docs/img/sakshi-cov-1440.png" alt="The coverage accounting: inspected, encrypted, unread and pending, with a reason for every unread byte" width="640"> |
| What a visitor sees: the claim, and beside it the coverage command's own output on `id1-cn_packet-injection.pcap` - 46.46% inspected, 43.83% unread, and the reason named. | The accounting itself: five classes that sum to the file, and a delta a reader can check. This is the part no other capture tool prints. Captured from <https://samrudh2006.github.io/sakshi/>, not from a local build. |

### Architecture

```mermaid
flowchart LR
  A[pcap / pcapng] --> B[capture.py<br/>link types, endianness, timestamps]
  B --> C[decode.py<br/>Ethernet · VLAN · IP · TCP · UDP]
  C --> D[proto.py<br/>DNS · TLS · HTTP · Modbus]
  D --> E[detect.py<br/>findings with the packets they came from]
  C --> F[ledger.py<br/>every byte classified and summed]
  F --> G[report.py<br/>findings + coverage + delta]
  E --> G
```

| Module | What it does | Where |
| --- | --- | --- |
| `capture.py` | reads pcap and pcapng, both endiannesses, several link types | `sakshi/capture.py` |
| `decode.py` | decodes Ethernet, VLAN, IPv4, IPv6, TCP and UDP | `sakshi/decode.py` |
| `proto.py` | the application parsers: DNS, TLS, HTTP, the cleartext logins, the industrial protocols (Modbus/TCP, S7comm, IEC 60870-5-104, DNP3, BACnet/IP, OPC UA), and SMB, RDP, Kerberos | `sakshi/proto.py` |
| `detect.py` | turns decoded traffic into findings, each citing its packets | `sakshi/detect.py` |
| `ledger.py` | classifies every byte of the file and sums the classes against the file size | `sakshi/ledger.py` |
| `streams.py` | reassembles TCP streams so an application parser sees a message, not packets | `sakshi/streams.py` |
| `report.py` | the ranked page: findings, coverage, and the delta | `sakshi/report.py` |
| `bench/measure.py` | produces every number in the table below | `bench/measure.py` |

sakshi is not on PyPI yet, so install it from the repository:

```
pip install "git+https://github.com/Samrudh2006/sakshi.git"
sakshi scan capture.pcap
```

Or from a clone, which is the same thing: `git clone https://github.com/Samrudh2006/sakshi && cd sakshi && pip install .`
That is the whole install on Linux, macOS, Kali and Termux. On Windows (cmd or PowerShell) the same
line works with `py -m pip install "git+https://github.com/Samrudh2006/sakshi.git"`.
Termux first time: `pkg install python` before the install line.

No Docker. No Zeek. No tshark. No Suricata. No API keys. Python 3.8+ and the standard library.

## The blind spot this tool is built around

Every pcap tool shows you what it found. Almost none tells you what it *skipped*.

A capture where 40% of the bytes went unread looks identical to a clean capture in most reports: no
alerts, green light. That is how an analyst misses the one stream that mattered, because the tool
never said it could not read it.

sakshi accounts for every byte and refuses to be quiet about the rest. This is the real output of
`sakshi coverage` on a public capture from Netresec's packet-injection set, downloaded and run
without modification:

```
$ sakshi coverage id1-cn_packet-injection.pcap
file        id1-cn_packet-injection.pcap (pcap (microsecond), 72.4 KB)
packets     155
  header           6.8 KB    9.71%
  inspected       32.5 KB   46.46%
  encrypted           0 B    0.00%
  unread          30.7 KB   43.83%
  pending             0 B    0.00%
reconciled  yes

unread reasons
  stream_head_missing                gap            30.0 KB   42.86%  x1
  app_payload_after_parse            gap              442 B    0.62%  x1
  ethernet_padding                   opaque           252 B    0.35%  x42
```

The 43.83% is not a parser failure being hidden. The capture itself is missing 6,400 bytes, and they
were the bytes that carried the HTTP response head, so the body behind them could not be framed. The
report says exactly that, and counts the missing bytes separately as bytes the capture never held.

`docs/MEASUREMENTS.md` records 43.48% for this same capture in its accounting table, because that
table is produced by `bench/measure.py` rather than by the `coverage` command. The two numbers are
0.35 points apart and both are in the repo, rather than one being edited to match the other.

![real run](docs/cli-run.png)

You get `sakshi-report.html` (one self-contained page, no external assets) and, with `--json`, the
same result machine-readable.

## Measured, not claimed

Full method and per-capture tables: [`docs/MEASUREMENTS.md`](docs/MEASUREMENTS.md). Corpus: eight
real captures, six of them malware exercises from malware-traffic-analysis.net (2026) that publish
their own answers, plus two real non-malware captures. No capture was generated for the test.

| measurement | result | source |
| --- | --- | --- |
| byte reconciliation | **8 of 8 captures** | `bench/results.json -> captures` |
| volume | 177,737 packets / 175,978,815 bytes | `bench/results.json -> totals.packets`, `bench/results.json -> totals.bytes` |
| published indicators observable in the captures | 38 (33 domains, 5 IPs) | `bench/results.json -> totals.indicators_observable`, `bench/results.json -> totals.domains_observable`, `bench/results.json -> totals.ips_observable` |
| of those, surfaced by the report | **38 of 38** | `bench/results.json -> totals.indicators_surfaced` |
| published URLs whose host is in the capture | 49 of 49 | `bench/url-recall.json -> totals.urls`, `bench/url-recall.json -> totals.host_in_capture` |
| of those, named by a parsed section | **49**, none listed only as a conversation endpoint, 0 named nowhere | `bench/url-recall.json -> totals.surfaced_in_parsed_section`, `bench/url-recall.json -> totals.surfaced_as_flow_endpoint_only`, `bench/url-recall.json -> totals.not_named` |
| findings adjudicated against published answers | **10 true positive, 0 false positive, 3 undetermined** | hand-checked, verdict and basis listed per finding |
| detection findings on the two non-malware captures | 0 | only the informational coverage line fires |
| speed | 8.6 MB / 10,172 packets in 0.14 s, 47.6 MB / 39,565 packets in 0.45 s | 73,180 packets/s and 87,148 packets/s, median of three cold runs, AMD EPYC 9655P single core, Python 3.10.12, standard library only (bench/speed.json). The cost is per packet, so a MB/s figure moves with packet size for identical code |
| time from dropping a capture to a verdict, in the browser | 3.9 s on a first visit, 1.5 s for a later capture in the same tab | headless Chrome, one fresh browser profile, this measurement host's network; the first visit includes the one-time runtime fetch (`bench/browser-path.json -> summary.first_visit_seconds`, `bench/browser-path.json -> summary.second_scan_seconds`) |

**What those numbers do not say.** 38 of 38 measures *surfacing*, meaning the report named the
indicator with its evidence, not that it flagged anything as malicious. The corpus is eight
captures, not a benchmark suite. The two non-malware captures are not a false-positive rate. An
indicator that exists only inside encrypted payload is excluded from the denominator, because no
passive tool can see it.

The URL figure keeps three kinds of naming apart rather than adding them up. A URL is a host and a
path, and the path of an HTTPS download is inside TLS, so a capture can usually show only the host:
all 49 published URLs have their host in the capture, 5 appear in it whole, and the rest are counted
as named when the report names the host, which is the most the capture supports. All 49 are named by
a parsed section - a DNS question, a server name, an HTTP host or target, a carved file, a finding -
and none appears only as the far end of a conversation.

The path is measured the same way and kept apart too. Of the 49, 15 are a root path, where the host
is the whole observable; of the 34 that have a path, 10 carry it as a parsed cleartext request and 1
inside another cleartext payload. The rest are inside TLS, and this tool does not open TLS: that is
stated once, as a boundary, with the captures it costs and what supporting it would take, rather than
carried here as a figure that would read as a measurement of the tool.

That last number was 46 until it was measured by hand. Three URLs on `83.141.88.113:8133` were
scored as unparsed, and the explanation written beside them said their paths were never in the
capture. Both were wrong: the tool had parsed those requests and printed their paths, and the score
compared a Host header that carries a port with a URL host that does not, so a request the report
had read was credited to nothing. The rule now strips the port before the comparison, which moved
the figure to 49 and removed a paragraph that was describing a limitation the tool did not have.

Two captures carry a large blind spot, and both are explained in the measurement file rather than
averaged away: `2026-09-08-XWorm-post-infection-traffic.pcap` is 27.65% unread because it is a
binary protocol on a non-standard port with no parser, and `id1-cn_packet-injection.pcap` is 43.48%
unread for the truncated-capture reason above.

## What it reads

| area | what you get |
| --- | --- |
| **Accounting** | every captured byte classified as header / inspected / encrypted / unread(reason), reconciled against the packet bytes and the file size, with the delta printed |
| **Flows** | conversations, top talkers by bytes, protocol mix, durations |
| **DNS** | questions, answers, rcodes, DGA-like scoring with the features that fired, tunnelling shape, NXDOMAIN bursts |
| **TLS** | SNI, ALPN, negotiated versions, JA3, certificate subject/issuer/SAN/validity, encrypted byte counts |
| **HTTP** | requests, hosts, user agents, status codes, Basic auth, form posts, and every response body carved and hashed with SHA-256 + MD5 - including a body whose first bytes match no known type, which is reported as unidentified bytes rather than dropped |
| **Modbus/TCP** | unit id, function code, register address and value, writes separated from reads, exception responses. On the 118-packet Modbus capture in `tests/fixtures/modbus-write.pcap` this moved 6.36% of captured bytes from unread to inspected, found 6 writes to unit 10 and 14 exception responses, and the accounting still reconciles to the byte |
| **S7comm** | TPKT, COTP and the S7 PDU: PDU type, service, Read Var and Write Var items with area, data block and address, userdata function groups, PLC control PI services. On a real 93-packet Siemens capture (a TIA Portal session that downloads a block and issues a PLC control command) it moved 36.41% of captured bytes from unread to inspected, surfaced 2 high findings, and the accounting still reconciled to the byte. A port-102 capture whose payload is another ISO-TSAP protocol keeps those bytes unread as `s7_payload_not_decoded` |
| **IEC 60870-5-104** | APCI and ASDU, the type ids, the U-format frames, and the interrogation command with the station and point it addresses. Fixture: `tests/fixtures/iec104-interrogation.pcap` |
| **DNP3** | link-layer CRC verified before the frame is read, transport function, and the application objects of a select and an operate. Fixtures: `tests/fixtures/dnp3-read.pcap`, `tests/fixtures/dnp3-select-operate.pcap` |
| **BACnet/IP** | the BVLC, NPDU and APDU walk, Who-Is and I-Am, and objects by object id. Fixtures: `tests/fixtures/bacnet-array-elements.pcap`, `tests/fixtures/bacnet-ip-mstp-mix.pcap` |
| **OPC UA** | the Hello/Ack and open-channel handshake, the endpoint security policy, and a finding when the policy is `None`. Fixture: `tests/fixtures/opcua-securitypolicy-none.pcap` |
| **Kerberos** | the KDC exchange: principal, realm, service, the encryption types offered, and pre-authentication failures. Fixture: `tests/fixtures/kerberos-kinit.pcap` |
| **RDP** | the X.224 negotiation, the chosen security, the account in the cookie, and a downgrade finding. Fixtures: `tests/fixtures/rdp-to-tls.pcap`, `tests/fixtures/rdp-downgrade.pcap` |
| **SMB** | negotiation and dialects, the share and the file names, the account that authenticated, SMB1 named where the session used it, and the bodies behind SMB2 reads and writes carved with SHA-256 + MD5. Fixtures: `tests/fixtures/smb2-session.pcap`, `tests/fixtures/smb2-file-copy.pcap` |
| **Cleartext logins** | FTP, SMTP (AUTH LOGIN/PLAIN), POP3, IMAP, Telnet, SNMP community strings |
| **Behaviour** | beaconing with interval mean/stdev/CV, port scans, host sweeps |
| **Files** | every carved body hashed with SHA-256 + MD5, with its size, its stream, and the download it came from: the URL the response declared, or failing that the host and path the client asked for, marked `~` so a reader can tell a URL the capture states from one derived from the request. A body is paired with a URL only where the capture states the pairing; nothing is paired by ordering or proximity, and a download the capture never shows is counted as not carved rather than matched to the nearest hash. Response bodies and request bodies are counted apart, because a body sent is not a body delivered |
| **Evidence** | every finding carries packet numbers, stream keys, hashes or byte offsets |

Formats: pcap (microsecond and nanosecond, both endiannesses) and pcapng (EPB, SPB, multiple
interfaces). Link types: Ethernet, VLAN/QinQ, Linux cooked v1/v2, BSD loopback, raw IP.
Network: IPv4 with fragment reassembly, IPv6 with extension headers, GRE, ESP.
Transport: TCP with stream reassembly and gap tracking, UDP, ICMP/ICMPv6.

## What this does not claim

Nine limits, stated so a reader could argue with them. Each one names the test or guard that
makes it true, and `scripts/check_limits_backed.py` fails if a named test stops existing.

- **QUIC is named, never inspected.** A QUIC initial packet is counted as encrypted and named, because a reader with no key cannot see inside it. It is not parsed, and nothing in its payload is surfaced.
- **TLS payload stays opaque.** A pcapng decryption-secrets block is counted, named in the errors and then left alone: a supplied key does not make TLS readable. What this costs, measured rather than described: of the 49 published URLs in the corpus, 23 have a path that never appears in the capture, and all 23 hosts do appear - the tool names every one of them from the TLS server name and counts their bytes as encrypted, in four captures (2026-08-10 traffic 5, 2026-11-13 CleaFake 3, 2026-11-16 NetSupport-RAT 10, 2026-12-10 Macfinger 5). A connection is not lost; the path inside it is, and the report says so per connection rather than as a percentage. Supporting those paths would take key material: a decryption-secrets block is skipped and named today, and turning it into a decrypted stream is a TLS implementation, not a parsing change. No passive capture can do it, which is why this is a boundary and not a gap.
- **SMB transfers are joined by offset; no capture here splits a download.** A write carries where its bytes belong in the file, so writes of one id are joined into one file. A read response does not, so each response is paired with the request that asked for it, which gives it the offset and the name; a download split across several reads would join the same way, but no capture in this repository contains one, so that path is held by the parser test and the join test rather than end to end. A hole between two offsets is reported as missing bytes, and a file written and read back in one session is two transfers, not one.
- **RDP is read up to the security handshake.** The negotiation, the chosen security, the cookie account and a downgrade are read. Session graphics and keystrokes are not decoded, so what a user did inside the session is not in the report.
- **A payload a parser cannot frame stays unread, with a reason.** When bytes do not fit a protocol's own structure the parser refuses them and the ledger records why (`iec104_not_framed`, `dnp3_not_framed`, `opcua_not_framed`, `smb_not_framed`, `rdp_not_framed`, `kerberos_not_framed`, `s7_payload_not_decoded`, `bacnet_not_decoded`) instead of counting them as inspected.
- **No streaming mode beyond one file.** A capture is refused before a byte is read when holding it would not fit: past 1 GiB always, and under that whenever its estimated peak - 2.5 times the file, measured - is larger than the memory free at that moment. The refusal names the file size, the estimate and the free memory, instead of reading until the machine runs out; a named pipe or a device is refused too, because a scan reads a whole file and opening a pipe blocks until a writer appears; a stream belongs on stdin, which is spelled `-`. Peak memory is about 2.5 times the file. Two captures can be compared with `sakshi diff before.pcap after.pcap`, which reports findings that appeared, findings that went, and the change in byte coverage; it does not align packets or reassemble a conversation across the two files.
- **An unparsed stream is described, not decoded.** When no parser reads a stream, the report carries its byte-level shape and says "no parser; byte-level shape only": the byte count in each direction, the Shannon entropy over that whole buffer, and the most repeated 18-byte block with how many times it recurs and at which offsets. No protocol is named and nothing is called decoded. A shape is a lead; a guess dressed as a parse is a worse lead than none.
- **A file inside a stream is identified, not the stream read.** Only where no parser read the stream: a framed transport (SMB2, RDP, Kerberos, the OT protocols) interleaves its own headers into the payload, and carving a magic-to-trailer span through one produces a corrupt file with a sha256 of its own - measured once at 1,511,606 bytes carrying 23 SMB2 headers, beside the parser's correct 1,508,939-byte file. When a stream's head is missing there is no request line to parse, so a file carried in its body is found by magic and bounded by the format's own trailer: JPEG from `FF D8 FF` to the first `FF D9`, PNG to the end of its `IEND` chunk, PDF to `%%EOF`. Nothing without a trailer is carved - ZIP and gzip have no reliable mid-stream end - and a magic with no trailer yields nothing rather than a file running to the end of the buffer. The carve names the artefact with its sha256 and size; it does not make the surrounding bytes inspected, and the bytes around it stay unread.
- **Findings are heuristics with their evidence attached, never verdicts.** Every threshold and weight is written down in [`docs/METHOD.md`](docs/METHOD.md).

**How each of these is checked.** One row per limit, same order. A limit nobody tests is a
sentence, so each row names the narrowest thing that would go red if the sentence stopped being
true; a row that says `untested` states what a test would have to do, and the count is held by
`MAX_UNTESTED` in `scripts/check_limits_backed.py`.

Each row also says which of two kinds it is, because they are answered differently. A **boundary**
is a property of a passive capture or of this tool's stance: no work would remove it, and the page
states it so a reader can plan around it. A **gap** is something the tool does not do yet: it is
work, and saying so is how it gets chosen. `scripts/check_limits_backed.py` refuses a row without
either word, so the split cannot quietly stop being maintained.

| Limit | Held by |
| --- | --- |
| **gap** - QUIC is named, never inspected | `test_a_quic_initial_is_encrypted_not_unread`, `test_a_long_header_with_an_unknown_version_is_not_quic` |
| **boundary** - TLS payload stays opaque | `test_a_decryption_secrets_block_reconciles_and_is_named`, `test_tls_parser_rejects_non_tls` |
| **gap** - SMB transfers are joined by offset; no capture here splits a download | `test_the_writes_of_one_file_are_joined_into_one_file`, `test_a_hole_between_two_writes_is_counted_not_closed`, `test_the_read_request_carries_the_offset_the_response_lacks`, `test_a_read_is_placeable_now_that_it_is_paired_with_its_request`, `test_a_read_download_carries_the_name_from_the_create`, `test_a_file_written_and_read_back_is_two_transfers` |
| **gap** - RDP is read up to the security handshake | `test_the_session_after_a_standard_security_handshake_is_unread_with_a_reason`, `test_a_tls_session_is_counted_as_encrypted_not_unread` |
| **gap** - A payload a parser cannot frame stays unread, with a reason | `test_the_parser_refuses_what_is_not_modbus`, `test_the_parser_refuses_what_is_not_s7`, `test_it_refuses_what_is_not_iec104`, `test_it_refuses_what_is_not_dnp3`, `test_a_datagram_that_is_not_bacnet_is_refused`, `test_it_refuses_what_is_not_opcua`, `test_a_frame_that_is_not_s7_is_named_unread` |
| **gap** - No streaming mode beyond one file | `scripts/check_memory_claim.py`, `test_a_capture_past_the_memory_ceiling_is_refused_with_its_size`, `test_a_named_pipe_is_refused_instead_of_hanging`, `test_a_file_under_the_ceiling_that_does_not_fit_is_refused_with_the_estimate`, `test_the_diff_payload_has_no_packet_alignment` |
| **gap** - An unparsed stream is described, not decoded | `test_the_shape_says_plainly_that_nothing_was_parsed`, `test_the_shape_reports_measured_numbers_with_their_evidence`, `test_a_parsed_stream_carries_no_shape` |
| **gap** - A file inside a stream is identified, not the stream read | `test_the_file_inside_a_headless_stream_is_carved`, `test_a_framed_transport_is_not_carved`, `test_a_magic_with_no_trailer_is_not_carved`, `test_zip_and_gzip_are_not_carved_mid_stream` |
| **boundary** - Findings are heuristics with their evidence attached, never verdicts | `scripts/check_method_thresholds.py` |

## Use it in a pipeline

```bash
sakshi scan capture.pcap -o report.html --json report.json      # both outputs
sakshi scan capture.pcap --redact                               # mask recovered passwords
sakshi scan capture.pcap --max-seconds 30                       # stop early; unread is reported
sakshi scan capture.pcap --fail-on high                         # exit 1 for CI gates
sakshi scan - -o report.html                                     # read the capture on stdin
sakshi coverage capture.pcap                                    # accounting only
```

Exit codes: `0` success, `1` a finding at or above `--fail-on`, `2` bad input.

## Why it can run anywhere

`sakshi` imports nothing outside the Python standard library. That is a design constraint, not an
accident: the equivalent tools in this space are Docker images that compile Zeek and TShark, which
is a fine choice on a SOC server and a non-starter on a phone, a locked-down Windows laptop, or a
Kali box you have ten seconds on. See [`docs/PRIOR-ART.md`](docs/PRIOR-ART.md) for what each
existing tool requires and what it says about traffic it did not parse.

CI runs the installed command on **ubuntu, windows and macos** (Python 3.8 and 3.12) and inside a
**Termux userland** container, on every push.

## Development

```bash
git clone https://github.com/Samrudh2006/sakshi && cd sakshi
python -m unittest discover -s tests -v      # tests run on real captures in tests/fixtures
python3 scripts/check_all.py                 # every guard; read the exit code, not a tail
python3 scripts/check_all.py --shard 1/4     # a quarter of the guards; the floor and the test suite stay whole
python3 scripts/check_live.py                # what GitHub Pages serves, against this checkout
python bench/measure.py                      # the corpus measurement, writes bench/results.json
python bench/render_measurements.py          # regenerates docs/MEASUREMENTS.md
```

`tests/fixtures/` holds real traffic: two whole captures and a 1,500-packet slice of a malware
capture. Nothing is synthetic, because the accounting claims are about real packets.

## Data and credit

Malware captures: [malware-traffic-analysis.net](https://malware-traffic-analysis.net/) (2026
exercises, with their published IOC notes). Non-malware captures:
[Netresec's public pcap list](https://www.netresec.com/?page=PcapFiles). Neither project endorses
this tool; the captures are used as a public test corpus and are not redistributed here.
The Modbus capture in `tests/fixtures/modbus-write.pcap` and the S7 capture in
`tests/fixtures/s7comm-download-db1.pcap` are two files from
[automayt/ICS-pcap](https://github.com/automayt/ICS-pcap) (Apache-2.0), kept so the industrial
parsers are tested on real traffic rather than bytes this repository made up.

## Licence

MIT. See [LICENSE](LICENSE).


## Before you commit

Every commit in this repository must be authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent, bot or
tool name in either field. A fresh clone resolves whatever identity the environment
gives it, so set it once per clone:

    git config user.name "Venkata Satya Samrudh Dwivedula"
    git config user.email "samrudhdwivedula12@gmail.com"

`scripts/check_commit_identity.py` reads the last fifty commits, the identity the next
commit would use, and the pre-commit hook, and fails on anything that is not his. CI
runs it on every push.
