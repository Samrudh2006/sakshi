# Every number this project publishes

This page is a register, not a highlight reel. Each of the 18 records in `bench/` is listed with what it measures, what it does not cover, the figure it holds now, and the guard that holds it. `scripts/render_numbers.py` renders this page from `bench/register.json` and the records themselves, so every number below is read out of the file it came from; `scripts/check_numbers.py` fails when the page stops matching them, and when a record exists that this register does not name.

A record with an empty guard column is a record nothing checks. That column is printed empty on purpose: a measurement nobody verifies is worth knowing about, and hiding it would make this page a claim rather than an account.

## What is measured where

| record | what it measures | unit | figure now |
| --- | --- | --- | ---: |
| `bench/captures.json` | which public captures the corpus is made of, where each was downloaded from, and the sha256 this project measured it with | files and sha256 | 28 captures listed |
| `bench/results.json` | the byte accounting of each capture: what each parser read, what is encrypted, what no parser read and why, whether the five classes sum to the file size, and what indicators the capture contained against what the tool surfaced | bytes, percent of file bytes, counts of indicators | 175,978,815 bytes across the corpus |
| `bench/results-industrial.json` | the same byte accounting on industrial control protocol captures | bytes, percent of file bytes | 9 industrial captures |
| `bench/results-kerberos.json` | byte accounting on the kerberos captures | bytes, percent of file bytes | 3 kerberos captures |
| `bench/results-rdp.json` | byte accounting on the rdp captures | bytes, percent of file bytes | 4 rdp captures |
| `bench/results-smb.json` | byte accounting on the smb2 captures | bytes, percent of file bytes | 4 smb2 captures |
| `bench/compare-results.json` | file framing bytes: how many bytes of each capture this tool attributes to framing, against the same figure from a peer tool | bytes | 28 captures compared |
| `bench/compare-results.xeon-6975p.json` | the same comparison run on a second CPU, kept to show the framing figures are not an artefact of one machine | bytes | 28 captures compared on the second machine |
| `bench/speed.json` | cold wall-clock time for a scan, three runs per file, one process each, with the machine and the method recorded | seconds, packets per second | 2 files timed |
| `bench/phase-profile.json` | where a scan spends its time, phase by phase: read, decode, protocol handling, findings, html, json | milliseconds, microseconds per packet | 3 captures profiled |
| `bench/page-profile.json` | what the report page costs the browser: bytes and gzip bytes, elements, tables, cells, document height, a full relayout and DOMContentLoaded, at 1440 and at 390 | bytes, elements, milliseconds, pixels | 3 report pages measured |
| `bench/browser-path.json` | the console page end to end in a browser: upload to verdict per capture, page load time, and the bytes and requests the page transfers | milliseconds, bytes, request count | 18 requests for the console page |
| `bench/url-recall.json` | for every URL in the published answer files: whether its host appears in the capture at all, and whether the tool named it, named it only as a flow endpoint, or named it nowhere | URLs, counts by outcome | 49 published URLs accounted for |
| `bench/report-layout.json` | the report's file table and findings block measured against their own boxes at 1440 and at 390: cells clipped, wrapper overflow, the digest form, tables that need a sideways scroll | pixels, element counts | 2 widths measured |
| `bench/rendered-sizes.json` | the rendered box of every drawing on the landing page, at both widths, against a legibility floor | pixels | 2 widths measured |
| `bench/findings-dump.json` | the findings text for six captures, dumped so the wording of a finding could be read outside the report | text | 6 captures dumped |
| `bench/bypasses.json` | every gate a landing skipped: the commit it could not run against, the gates, the reason, what was checked instead, and when | entries | 0 bypass(es) recorded |
| `bench/ground-truth/mta-2026.json` | the published answer for each capture: indicators, domains, IPs and hashes, each labelled observable or refused, with the source it came from | indicators, domains, hashes | 5 published answer file(s) |

## What each record covers, and what it does not

| record | covers | does not cover | held by |
| --- | --- | --- | --- |
| `bench/captures.json` | every capture the project reports on, malware and benign | whether the publisher still serves the same bytes: that is answered by the nightly re-fetch, which re-downloads and re-hashes, not by this file | nothing |
| `bench/results.json` | the eight public captures that carry a published answer file | protocols this tool has no parser for: their bytes are counted as unread, which is a gap in the tool rather than in the capture, and the unread reasons are listed so the two can be told apart | `scripts/check_page.py`, `bench/check_results.py --fresh, nightly` |
| `bench/results-industrial.json` | nine industrial captures: bacnet, dnp3, modbus, s7comm, iec104 and opc-ua | indicators: these captures have no published answer file, so this record says what was read and never claims what was found | `scripts/check_industrial_corpus.py` |
| `bench/results-kerberos.json` | the kerberos captures in the corpus | indicators or a peer comparison; these files exist so the page's protocol table is drawn from measured runs rather than typed | nothing |
| `bench/results-rdp.json` | the rdp captures in the corpus | indicators or a peer comparison; drawn into the page's protocol table, not re-measured by any guard | nothing |
| `bench/results-smb.json` | the smb2 captures in the corpus | indicators or a peer comparison; drawn into the page's protocol table, not re-measured by any guard | nothing |
| `bench/compare-results.json` | every capture in the corpus | which tool is right: it records what each reported, and a disagreement is a question about the capture rather than a verdict | `scripts/check_compare_numbers.py` |
| `bench/compare-results.xeon-6975p.json` | every capture in the corpus, on the other machine | anything the first file does not: it is a second reading of the same question, and no guard compares the two | nothing |
| `bench/speed.json` | the captures the page quotes a speed for | warm runs or a phase split: those are in the phase profile, and a cold run on a different machine is a different figure rather than a faster or slower version of this one | `scripts/check_speed_claims.py` |
| `bench/phase-profile.json` | the three hash-bearing malware captures | memory or CPU instruction counts, and it does not say what a slower machine would do: the CPU is recorded so a reader can see the figure is about one machine | `scripts/check_performance_doc.py` |
| `bench/page-profile.json` | the same three malware captures, measured in a named browser version on a named machine | first paint: the headless browser reports no paint entries, so the record carries a wall-clock screenshot delta as a proxy and says so rather than publishing a paint figure it could not measure | `scripts/check_page_budget.py`, `scripts/check_performance_doc.py` |
| `bench/browser-path.json` | the console page on the published site, in a fresh browser profile per run | the analysis engine's own speed, which is measured elsewhere; and no guard re-measures it, so it is a record of a past run rather than a standing claim | nothing |
| `bench/url-recall.json` | the captures with published answer files | URLs whose host never appears in the capture: they cannot be found by any tool, and the record counts them as not in the capture rather than as a miss, so the two directions stay apart | `scripts/check_url_recall.py` |
| `bench/report-layout.json` | one fixture with the most findings and evidence rows among those that carry carved files | the widest real capture's findings block, which is a different page: the page profile measures that one for cost, and the layout record is about one deliberately hard fixture | `scripts/check_report_layout.py` |
| `bench/rendered-sizes.json` | docs/index.html | whether a drawing is correct or useful: it measures that it is big enough to read, which is the fault that got past every static check | `scripts/check_rendered_sizes.py` |
| `bench/findings-dump.json` | six captures | nothing reads it today: no guard and no renderer opens this file, so it is the one record here that can go stale without anything noticing | nothing |
| `bench/bypasses.json` | every bypass taken through scripts/land.py | a bypass taken without land.py: a commit made with --no-verify leaves no trace, which is why GUARDS.md names that as a person's job rather than a checker's | `scripts/check_bypasses.py` |
| `bench/ground-truth/mta-2026.json` | the captures published by malware-traffic-analysis.net that this corpus uses | indicators a capture does not contain: a hash or domain the publisher lists but the traffic never carried is refused with a reason rather than counted as a miss | `scripts/check_ground_truth_labels.py`, `scripts/check_url_recall.py` |

## Which number answers which question

A reader who arrives with a question rather than a record should start here. Each row names the record to open and what to look at inside it.

| question | record | what to look at |
| --- | --- | --- |
| How long does a scan take, and where does the time go? | `bench/phase-profile.json` | run_ms per capture, split into read, decode and protocol handling; bench/speed.json holds the same runs as cold wall-clock times with the machine named |
| What share of a capture does the tool actually read? | `bench/results.json` | inspected, encrypted and unread bytes per capture, with the five classes summed against the file size |
| Does it find what the capture's published answer file says it should? | `bench/ground-truth/mta-2026.json` | the published indicators, domains and hashes, each labelled observable or not in the capture; bench/url-recall.json is the per-URL account against it |
| How fast is the report page for the person who opens it? | `bench/page-profile.json` | bytes, elements, a full relayout and DOMContentLoaded at a desktop and a phone width, on the widest real capture |
| Does the report fit a phone without a sideways scroll? | `bench/report-layout.json` | every cell of the file table and the findings block measured against its own box at 1440 and at 390 |
| Is every drawing on the page big enough to read? | `bench/rendered-sizes.json` | the rendered box of each chart and figure at both widths, against a floor of 300 by 120 at 1440 and 280 by 120 at 390 |
| How does it compare with a tool that does the same job? | `bench/compare-results.json` | file framing bytes from this tool and from a peer on every capture in the corpus; the second file is the same comparison on another CPU |
| What does the console cost in a real browser? | `bench/browser-path.json` | upload to verdict, page load time, and the bytes and requests the console page actually transfers |
| Which gates were bypassed, when and why? | `bench/bypasses.json` | one entry per bypassed gate: the commit it could not run against, the reason, and what was checked instead |

## Records nothing holds

11 of the 18 records are read by a guard, or by a renderer a guard compares. The rest are listed here with what each one is and is not:

* `bench/captures.json` - which public captures the corpus is made of, where each was downloaded from, and the sha256 this project measured it with. Whether the publisher still serves the same bytes: that is answered by the nightly re-fetch, which re-downloads and re-hashes, not by this file
* `bench/results-kerberos.json` - byte accounting on the kerberos captures. Indicators or a peer comparison; these files exist so the page's protocol table is drawn from measured runs rather than typed
* `bench/results-rdp.json` - byte accounting on the rdp captures. Indicators or a peer comparison; drawn into the page's protocol table, not re-measured by any guard
* `bench/results-smb.json` - byte accounting on the smb2 captures. Indicators or a peer comparison; drawn into the page's protocol table, not re-measured by any guard
* `bench/compare-results.xeon-6975p.json` - the same comparison run on a second CPU, kept to show the framing figures are not an artefact of one machine. Anything the first file does not: it is a second reading of the same question, and no guard compares the two
* `bench/browser-path.json` - the console page end to end in a browser: upload to verdict per capture, page load time, and the bytes and requests the page transfers. The analysis engine's own speed, which is measured elsewhere; and no guard re-measures it, so it is a record of a past run rather than a standing claim
* `bench/findings-dump.json` - the findings text for six captures, dumped so the wording of a finding could be read outside the report. Nothing reads it today: no guard and no renderer opens this file, so it is the one record here that can go stale without anything noticing

A record in this last list is not a defect on its own: some of them are inputs a person reads once, and one of them is a second machine's answer kept for comparison. The defect would be leaving it off the list, which is what `scripts/check_numbers.py` exists to prevent - it refuses a `bench/` record that no entry here names.
