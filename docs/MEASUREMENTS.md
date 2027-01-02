# Measurements

Every number here comes from `bench/measure.py` over the captures listed below. Re-run it on the same files and you get the same numbers; the script prints what it did and writes `bench/results.json`.

## Corpus

Every capture is fetched from its publisher by `bench/fetch_captures.py` from the list in `bench/captures.json`, which records the download URL and the sha256 this project measured with. The fetch is polite - one request a second, a descriptive User-Agent, and a file already on disk is not downloaded again - because the corpus depends on two small publishers staying up. Re-deriving every number below is two commands:

```
python bench/fetch_captures.py --dest captures
python bench/measure.py --captures captures
```

`bench/results.json` is the committed output, and `.github/workflows/nightly.yml` re-fetches, re-measures and fails when the result drifts from it. If the two disagree, one of the capture or the tool changed, and neither is worth publishing a stale number about.

| capture | label | packets | captured bytes | format |
| --- | --- | ---: | ---: | --- |
| `2026-08-10-traffic.pcap` | malware | 10,172 | 8,433,411 | pcap (microsecond) |
| `2026-09-08-XWorm-post-infection-traffic.pcap` | malware | 146 | 10,919 | pcap (microsecond) |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | malware | 51,294 | 41,012,899 | pcap (microsecond) |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | malware | 30,269 | 29,532,696 | pcap (microsecond) |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | malware | 39,565 | 46,983,294 | pcap (microsecond) |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | malware | 45,934 | 49,760,570 | pcap (microsecond) |
| `hao123-com_packet-injection.pcap` | benign | 202 | 173,358 | pcap (microsecond) |
| `id1-cn_packet-injection.pcap` | benign | 155 | 71,668 | pcap (microsecond) |

The malware captures are real exercises from malware-traffic-analysis.net (2026), each with a published answer file. The two non-malware captures are real traffic published by Netresec as packet-injection examples. No capture was generated for this test.

## 1. Byte accounting

| capture | inspected | encrypted | unread (blind spot) | file reconciled |
| --- | ---: | ---: | ---: | :---: |
| `2026-08-10-traffic.pcap` | 11.30% | 82.19% | 0.00% | yes (delta 0) |
| `2026-09-08-XWorm-post-infection-traffic.pcap` | 0.00% | 0.00% | 27.65% | yes (delta 0) |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | 0.47% | 92.77% | 0.00% | yes (delta 0) |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | 21.91% | 72.31% | 0.26% | yes (delta 0) |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 88.37% | 6.06% | 0.01% | yes (delta 0) |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 83.50% | 10.16% | 0.15% | yes (delta 0) |
| `hao123-com_packet-injection.pcap` | 94.81% | 0.00% | 0.21% | yes (delta 0) |
| `id1-cn_packet-injection.pcap` | 46.46% | 0.00% | 43.48% | yes (delta 0) |

Across **8 captures, 177,737 packets and 175,978,815 bytes**, every file reconciles: the packet classes add up to the packet bytes, and the file layout adds up to the file size, with a difference of zero. Nothing is dropped without a reason.

Two captures carry a large blind spot, and both are explained rather than hidden:

- `2026-09-08-XWorm-post-infection-traffic.pcap`: 27.65% of bytes are a binary protocol on a non-standard port with no parser. They are reported as `no_parser_for_tcp_stream`. The byte-level shape names their frame
  grammar: 49 messages client to server and 34 server to client, each length written in ASCII
  decimal and ended by a NUL, no byte left over in either direction, and every payload length a
  multiple of 16 bytes. The payloads themselves are not decoded and stay unread.

  The capture already carries the XWorm label, so this confirms a known label against public
  analysis rather than identifying an unknown protocol from bytes; what is genuinely blind is that
  the grammar was measured from the bytes first and matched to those sources afterwards. The frame
  matches published descriptions of XWorm: an ASCII length, a NUL, then AES-ECB
  ciphertext ([v3.1 analysis](https://pulgaa.com/projects/xworm-malware-analysis),
  [V7.1 analysis](https://github.com/ArtfulDodger10/XWorm-Analysis)). ECB is what makes every
  payload length a multiple of 16 and what makes a repeated plaintext come back as a repeated
  ciphertext block, and the server direction carries two distinct 16-byte payloads across 34
  messages, one of them 24 times. A third analysis describes this traffic as AES-GCM
  ([Part 2](https://xref.re/posts/xworm-part-2/)), which would not repeat a ciphertext block, so
  the repeats are evidence against that description and not against the family. The tool names no
  family itself: it reports the grammar it measured, and this identification is this note's, with
  its sources.

- `id1-cn_packet-injection.pcap`: 43.48% of bytes could not be framed because the capture is missing 6,400 bytes that held the HTTP response head. The missing bytes are counted separately as bytes the capture never held, and the unread bytes are labelled `stream_head_missing` rather than a generic "unparsed".

## 2. Indicator surfacing against published answers

For each published indicator we first check, independently of the parser, whether it is present in the capture file at all (string search for domains, packed-byte search for IPs). An indicator that never appears in the capture cannot be found by any tool, so it is excluded from the denominator.

| measure | result |
| --- | --- |
| published indicators observable in the captures | 38 |
| of those, surfaced in the report | **38** |
| domains | 33 of 33 |
| IP addresses | 5 of 5 |

"Surfaced" means the indicator is named in the report with its evidence: a DNS question, a TLS server name or certificate, an HTTP host or target, a carved file URL, or a finding row. It does not mean the tool called it malicious, and it says nothing about indicators that are not in the capture.

| capture | indicator | kind | in capture | surfaced |
| --- | --- | --- | :---: | :---: |
| `2026-08-10-traffic.pcap` | `applicationsformacos.co` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `freeprosoftzs.info` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `futupath.cyou` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `newlycrack.com` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `pc4soft.com` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `pcvision.org` | domain | yes | yes |
| `2026-08-10-traffic.pcap` | `rupatch.com` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `bnb-testnet.api.onfinality.io` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `bsc-testnet-dataseed.bnbchain.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `bsc-testnet-rpc.publicnode.com` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `bsc-testnet.drpc.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove.cc` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `data-seed-prebsc-1-s1.binance.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `data-seed-prebsc-1-s1.bnbchain.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `data-seed-prebsc-2-s1.binance.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `data-seed-prebsc-2-s2.binance.org` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `edge.wickenfell.cc` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `essentialmbandc.com` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `gitlab.com` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `ip-info.ff.avast.com` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `reg.datanode.in.net` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `socket.hollowick.cc` | domain | yes | yes |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | `we.datanode.in.net` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `adsmanagerast.pro` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `adsmanagertgo.click` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `anycheckgocap.com` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `crownherliving.com` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `wuntred.com` | domain | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `93.152.209.36` | ip | yes | yes |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | `94.26.0.162` | ip | yes | yes |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | `sable-thistle-plaixvio.pro` | domain | yes | yes |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | `windycitysmokedmeats.com` | domain | yes | yes |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | `2.56.127.220` | ip | yes | yes |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | `fern-moss-fiofkayn.pro` | domain | yes | yes |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | `ip-api.com` | domain | yes | yes |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | `sfwaretech.com` | domain | yes | yes |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | `2.56.127.220` | ip | yes | yes |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | `83.141.88.113` | ip | yes | yes |

### URLs

The notes publish full URLs as well as domains, and a URL is two observables: a host, which travels in the clear even when the path does not, and a path, which is inside TLS unless the request was cleartext or the whole URL was written into a body. So a URL is counted observable when its host appears in the capture bytes, and named when the report names that host. The three kinds of naming are kept apart, because they are different claims.

| measure | result |
| --- | --- |
| published URLs | 49 |
| whose host is in the capture | 49 |
| whose whole URL is in the capture in cleartext | 5 |
| named by a parsed section | **49** |
| listed only as a conversation endpoint | 0 |
| named nowhere | 0 |
| whose host is not in the capture at all | 0 |

The path is the other half of a URL, and it is measured the same way - kept apart rather than added up. Four kinds, and they partition the published set:

| what the capture shows of the path | URLs |
| --- | ---: |
| a root path: the host is the whole observable | 15 |
| the path carried by a parsed cleartext request | 10 |
| the path written inside another cleartext payload | 1 |
| the path nowhere in the capture | 23 |

So of the 34 URLs that have a path to show, 11 have it in the capture and 23 do not. A path the capture never shows is inside TLS, which no passive tool can open: it is counted as unsupported by the capture rather than as a miss, and the count says so instead of folding it into a figure that reads better. A path of three characters or fewer is never counted as seen in a body, because a string that short is not evidence of anything.

"Named by a parsed section" means a DNS question, a TLS server name or certificate, an HTTP host or target, a carved file URL, or a finding row - the same rule as the domain count above. "Listed only as a conversation endpoint" is the weaker claim: the report shows the address as the far end of a conversation and has parsed nothing on it, which is all a capture can support when the URL's path never appears in it.

| capture | published URLs | host in the capture | whole URL | named by a parsed section | listed as an endpoint | path shown | path not in the capture |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 6 | 6 | 0 | 6 | 0 | 0 | 5 |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | 13 | 13 | 1 | 13 | 0 | 2 | 3 |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | 13 | 13 | 0 | 13 | 0 | 1 | 10 |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 3 | 3 | 1 | 3 | 0 | 1 | 0 |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 14 | 14 | 3 | 14 | 0 | 7 | 5 |

Measured on AMD EPYC 9654 96-Core Processor, 1 core(s), Python 3.10.12, with `scripts/check_url_recall.py` refusing a file where a URL whose host is in the capture is recorded as named nowhere, or where a total is not the sum of its own records.

### Carved file hashes

| capture | published hashes | matched to a carved object |
| --- | ---: | ---: |
| `2026-08-10-traffic.pcap` | 4 | 0 |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 6 | 2 |

Only files carried over cleartext HTTP can be carved. Payloads delivered inside TLS are counted as encrypted bytes and are not hashed, which is why most published hashes do not appear here.

## 3. Findings, and whether they were right

Every detection finding on the corpus was checked against that exercise's published answer. `undetermined` means a low-severity observation the published answer neither confirms nor denies.

**`2026-08-10-traffic.pcap`**

| finding | verdict | basis |
| --- | --- | --- |
| Data submitted in cleartext to futupath.cyou | true positive | the exercise notes name futupath.cyou as the C2, POST / repeating |
| TLS to a bare IP address with no SNI | undetermined | the notes list no bare-IP TLS endpoint |

**`2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap`**

| finding | verdict | basis |
| --- | --- | --- |
| TLS to a bare IP address with no SNI | undetermined | 32.193.249.35:443 is not named in the notes; the named hosts appear over TLS with SNI |

**`2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`**

| finding | verdict | basis |
| --- | --- | --- |
| HTTP straight to a bare IP address: 94.26.0.162 | true positive | the notes list http://94.26.0.162/0909.mp4 as the payload fetch |

**`2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap`**

| finding | verdict | basis |
| --- | --- | --- |
| Mach-O 64-bit transferred over cleartext HTTP | true positive | the notes describe the arm64/x86_64 Mach-O payloads fetched from 2.56.127.220 |
| Data submitted in cleartext to 83.141.88.113:8133 | true positive | the notes name 83.141.88.113:8133 /api/t and /api/credentials as the infostealer's posts |
| HTTP straight to a bare IP address: 2.56.127.220 | true positive | the notes list http://2.56.127.220/<id> as the payload host |
| HTTP straight to a bare IP address: 83.141.88.113:8133 | true positive | same C2, named in the notes |

**`2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap`**

| finding | verdict | basis |
| --- | --- | --- |
| Mach-O 64-bit transferred over cleartext HTTP | true positive | same campaign; the carved SHA-256 matches a published hash |
| Data submitted in cleartext to 83.141.88.113:8133 | true positive | the published IOC list names this C2 and its /api paths |
| HTTP straight to a bare IP address: 2.56.127.220 | true positive | the published IOC list names this payload host |
| HTTP straight to a bare IP address: 83.141.88.113:8133 | true positive | same C2 |
| TLS to a bare IP address with no SNI | undetermined | 23.223.242.134:443 is not in the published list |

Totals: **10 true positive, 0 false positive, 3 undetermined** across six malware captures. No detection finding was raised on either non-malware capture; the only finding there is the informational coverage line. That is two captures, not a false-positive rate.

## 4. What a baseline reports on the same files

`bench/baseline_scapy.py` is a plain scapy pass that prints conversations, the shape of the script most people write first. It has no notion of bytes it did not read.

| capture | baseline conversations | packets with no IP/TCP/UDP layer | sakshi flows | sakshi unread bytes, each with a reason |
| --- | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 367 | 0 | 367 | 4 |
| `2026-09-08-XWorm-post-infection-traffic.pcap` | 2 | 0 | 2 | 3,019 |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | 187 | 22 | 190 | 0 |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | 542 | 106 | 543 | 76,750 |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 240 | 20 | 242 | 4,668 |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 488 | 132 | 492 | 73,673 |
| `hao123-com_packet-injection.pcap` | 4 | 0 | 4 | 361 |
| `id1-cn_packet-injection.pcap` | 18 | 0 | 18 | 31,162 |

## 5. Speed

| capture | captured bytes | packets | parse time | MB/s | packets/s | peak memory |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 8,433,411 | 10,172 | 0.13s | 62.9 MB/s | 75,910 | 27.5 MB |
| `2026-09-08-XWorm-post-infection-traffic.pcap` | 10,919 | 146 | 0.00s | 3.6 MB/s | 48,667 | 16.6 MB |
| `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` | 41,012,899 | 51,294 | 0.52s | 78.6 MB/s | 98,264 | 71.5 MB |
| `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap` | 29,532,696 | 30,269 | 0.32s | 91.7 MB/s | 94,003 | 57.2 MB |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 46,983,294 | 39,565 | 0.46s | 102.4 MB/s | 86,198 | 119.8 MB |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 49,760,570 | 45,934 | 0.52s | 95.3 MB/s | 87,996 | 122.3 MB |
| `hao123-com_packet-injection.pcap` | 173,358 | 202 | 0.00s | 57.8 MB/s | 67,333 | 15.2 MB |
| `id1-cn_packet-injection.pcap` | 71,668 | 155 | 0.00s | 35.8 MB/s | 77,500 | 14.5 MB |

Measured on one core of the machine that ran the benchmark. Both rates are printed because they answer different questions: the cost of a scan is per packet, so MB/s moves with the packet size of the capture while packets/s stays close, and a MB/s figure alone would read as a property of the tool when it is partly a property of the traffic.

These times come from `bench/results.json`, which is written by `bench/measure.py` and verified - not written - by the nightly job: the job re-measures and fails on drift, but it does not commit the file back. So the committed result can only get older between manual regenerations, and anyone re-running the measurement on a different machine will see different parse times for identical bytes. The `environment` block in `bench/results.json` records the machine that produced the committed figures; compare it before concluding that a disagreement is drift.

## 6. The industrial corpus

The Modbus and S7comm parsers are measured by this same script, on their own corpus, with `--label industrial`. Both captures ship with the repository under `tests/fixtures/` (Apache-2.0, published by automayt/ICS-pcap), so this section needs no download and no key, and it cannot disappear behind a publisher's outage:

```
python bench/measure.py --captures captures --label industrial --out bench/results-industrial.json
```

| capture | packets | captured bytes | inspected | unread (gap) | file reconciled | findings |
| --- | ---: | ---: | ---: | ---: | :---: | ---: |
| `modbus-write.pcap` | 118 | 8,269 | 6.36% | 11.40% | yes (delta 0) | 3 |
| `s7comm-download-db1.pcap` | 93 | 8,011 | 36.41% | 0.00% | yes (delta 0) | 3 |
| `iec104-interrogation.pcap` | 105 | 8,431 | 31.75% | 0.00% | yes (delta 0) | 3 |
| `dnp3-read.pcap` | 8 | 451 | 3.99% | 0.00% | yes (delta 0) | 1 |
| `dnp3-select-operate.pcap` | 12 | 720 | 9.72% | 0.00% | yes (delta 0) | 2 |
| `dnp3-write.pcap` | 8 | 458 | 5.46% | 0.00% | yes (delta 0) | 2 |
| `bacnet-array-elements.pcap` | 40 | 2,675 | 37.20% | 0.00% | yes (delta 0) | 1 |
| `bacnet-ip-mstp-mix.pcap` | 2,411 | 79,453 | 2.39% | 52.59% | yes (delta 0) | 1 |
| `opcua-securitypolicy-none.pcap` | 90 | 45,052 | 86.73% | 0.00% | yes (delta 0) | 3 |

Across **9 captures, 2,885 packets and 153,520 bytes**, every file reconciles and 19 findings are raised, 6 of them high. `scripts/check_industrial_corpus.py` re-measures these two files on every commit and fails when a number here moves, so this table is a tested claim rather than a stored one.

## 7. What a guard costs

A guard that takes a minute and a guard that is stuck look the same to a person with a shell timeout, so each guard in `scripts/` is timed here, twice, one process per run, on one tree:

```
python3 bench/measure_guard_timings.py
```

Measured on **AMD EPYC 9654 96-Core Processor** (`x86_64`), Python 3.10.12, commit `500b2d2`, warm: the guards were read from the clone at least once before this run, cap 120 s per run, 2 run(s) per guard. `check_all.py` is excluded because it runs the guards, and `check_guards_fail.py` because it runs a guard per case; timing either would time the set twice rather than time a guard.

The fault harness's shard 4 carries check_palette's two cases, and at ~47 s per clean or mutated run it cannot finish inside the 120 s window a shell command has here, so shard 4 is undecided in this environment rather than green. That is a fact about the window, not about the guard: the harness's own cap is 300 s and a case that outruns it comes back cannot-decide naming the guard and the cap.

| guard | run 1 (ms) | run 2 (ms) | status |
| --- | ---: | ---: | --- |
| `check_palette` | 47702 | 47681 | rc 0 |
| `check_checkout_bytes` | 19678 | 192 | rc 0 |
| `check_test_parity` | 16503 | 11705 | rc 0 |
| `check_staged` | 11406 | 2505 | rc 0 |
| `check_page_complete` | 6849 | 527 | rc 0 |
| `check_build_json` | 6331 | 541 | rc 0 |
| `check_rendered_sizes` | 4615 | 3552 | rc 0 |
| `check_report_layout` | 3211 | 3284 | rc 0 |
| `check_commit_identity` | 2932 | 2614 | rc 0 |
| `check_assets` | 2700 | 45 | rc 0 |
| `check_malformed_claim` | 2270 | 47 | rc 0 |
| `check_refusal_instructions` | 2095 | 154 | rc 0 |
| `check_self_test` | 1349 | 1089 | rc 0 |
| `check_page` | 1331 | 45 | rc 0 |
| `check_protocol_claims` | 1199 | 209 | rc 0 |
| `check_readme_row_numbers` | 1135 | 149 | rc 0 |
| `check_industrial_corpus` | 1099 | 1113 | rc 0 |
| `check_input_dependence` | 996 | 696 | rc 0 |
| `check_decoder_equivalence` | 885 | 138 | rc 0 |
| `check_test_count_moves` | 788 | 435 | rc 0 |
| `check_readme_render` | 677 | 152 | rc 0 |
| `check_protocol_table` | 543 | 201 | rc 0 |
| `check_protocol_accounting` | 532 | 127 | rc 0 |
| `check_flag_returns` | 396 | 371 | rc 0 |
| `check_method_thresholds` | 387 | 28 | rc 0 |
| `check_silent_skips` | 385 | 298 | rc 0 |
| `check_blind_chart` | 379 | 30 | rc 0 |
| `check_performance_doc` | 309 | 50 | rc 0 |
| `check_mech_chart` | 292 | 29 | rc 0 |
| `check_ci_parity` | 289 | 123 | rc 0 |
| `check_inspected_credit` | 206 | 192 | rc 0 |
| `check_bypasses` | 196 | 27 | rc 0 |
| `check_memory_claim` | 196 | 27 | rc 0 |
| `check_worktree_matches_index` | 192 | 180 | rc 0 |
| `check_svg_claims` | 180 | 83 | rc 0 |
| `check_compare_table_rendered` | 134 | 48 | rc 0 |
| `check_section_ownership` | 133 | 35 | rc 0 |
| `check_build_stamp` | 129 | 45 | rc 0 |
| `check_engine_sync` | 119 | 34 | rc 0 |
| `check_page_budget` | 111 | 24 | rc 0 |
| `check_page_stamp` | 106 | 22 | rc 0 |
| `check_test_temp_root` | 97 | 98 | rc 0 |
| `check_records_carry_content` | 97 | 86 | rc 0 |
| `check_cited_sources` | 91 | 92 | rc 0 |
| `check_console_samples` | 45 | 42 | rc 0 |
| `check_format_fixtures` | 38 | 34 | rc 0 |
| `check_limits_backed` | 37 | 34 | rc 0 |
| `check_workflow_scripts` | 28 | 28 | rc 0 |
| `check_compare_numbers` | 27 | 26 | rc 0 |
| `check_console_figures` | 22 | 26 | rc 0 |
| `check_speed_claims` | 24 | 24 | rc 0 |
| `check_url_recall` | 24 | 23 | rc 0 |
| `check_sections` | 23 | 23 | rc 0 |
| `check_figures_record` | 22 | 22 | rc 0 |
| `check_ground_truth_labels` | 22 | 22 | rc 0 |
| `check_console_counter` | 18 | 18 | rc 0 |
| `check_workflow_timeouts` | 18 | 18 | rc 0 |

**57 guards timed, 2 refused to be timed.** The slowest is `check_palette` at 47681 ms (47702 ms on its second run): it is slow, not stuck, and the fault harness's cap of 300 s sits well above it, so a case that outruns that cap is cannot-decide with the guard and the cap named rather than a fault.

A guard that exited 3 or any other non-zero code refused to look, so its duration says nothing about its cost and no figure is given for it:

| guard | status |
| --- | --- |
| `check_live` | not timed: did not finish at 30s |
| `check_numbers` | not timed: exit 1, FAIL bench/guard-timings.json is a record in bench/ and bench/register.json does not name it, so the page that says it l |

