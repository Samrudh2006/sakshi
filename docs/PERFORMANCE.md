# Where a scan spends its time

Measured by `bench/profile_phases.py` on AMD EPYC 9655P 96-Core Processor, Python 3.10.12, on 2027-01-01T12:51:05Z, warm page cache, median of 3 runs per phase. Regenerate with that script; this file is written from its output, not by hand.

| capture | packets | read | decode | handle | run | findings | html | json |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 10,172 | 19.6 ms | 33.9 ms | 71.2 ms | 124.8 ms | 0.9 ms | 0.7 ms | 6.1 ms |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 39,565 | 91.0 ms | 134.3 ms | 205.0 ms | 430.3 ms | 0.9 ms | 0.9 ms | 5.5 ms |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 45,934 | 100.0 ms | 155.9 ms | 231.0 ms | 486.9 ms | 1.4 ms | 1.1 ms | 10.1 ms |

Per packet, which is what the phases actually scale with:

| capture | bytes/packet | us/packet | MB/s on disk | decode share of the run |
| --- | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 845 | 12.26 | 69 | 27% |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 1,203 | 10.88 | 111 | 31% |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 1,099 | 10.60 | 104 | 32% |

What the split says, every figure derived from the table above:

* **protocol handling is the run.** 47% to 57% of a scan; decoding is 27% to 32%; reading the file 16% to 21%. Findings, the HTML report and the JSON payload together are 2% to 6% - the report is not what a scan costs.
* **The time scales with packets, not with bytes.** 10.6 to 12.3 microseconds per packet across captures whose bytes per packet run 845 to 1,203, while MB/s on disk moves 69 to 111 for the same code: the same work described per byte looks faster on a capture with larger packets. A 50 MB figure is bytes on disk; the cost is per packet.
* **The report is not the cost.** Findings, HTML and JSON take 7.3 to 12.6 ms even at 538,390 bytes of JSON output, so making the report faster would not move a scan.

`handle` is a residual - the run minus `read` and `decode` - so it carries the noise of both, which is why its share moves more between runs than the other two. `read` and `decode` are measured on their own passes over the same file.
## The page a reader opens

The section above is what a scan costs. This one is what a reader waits for. The report is a standalone HTML file, so its cost is bytes to parse, elements to build and layout to compute, and `bench/profile_page.py` measures all three on the same three captures by writing the page, opening it in Google Chrome 159.0.8154.58 at 1440px and at 390px, and reading the numbers out of the live document, median of 5 runs on AMD EPYC 9655P 96-Core Processor.

| capture | findings | bytes | gzip | elements | tables | rows | cells | height at 1440px | height at 390px |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 3 | 68,223 | 10,315 | 1,802 | 10 | 231 | 1,245 | 13,015 px | 11,328 px |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 5 | 96,088 | 12,675 | 2,586 | 13 | 324 | 1,602 | 13,461 px | 16,539 px |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 6 | 101,782 | 13,146 | 2,791 | 13 | 356 | 1,768 | 14,294 px | 17,375 px |

| capture | domInteractive | DOMContentLoaded | load | full relayout at 1440px | full relayout at 390px | screenshot delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 22.3 ms | 22.4 ms | 67.6 ms | 8.0 ms | 7.2 ms | 84 ms |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 24.2 ms | 25.1 ms | 71.6 ms | 8.5 ms | 8.6 ms | 80 ms |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 26.8 ms | 27.0 ms | 41.2 ms | 10.9 ms | 9.0 ms | 104 ms |

How each column was measured, because a timing without its method is a number nobody can repeat:

* **bytes** is the file as written; **gzip** is the same bytes compressed, which is what a reader downloads when the server compresses.
* **elements, tables, rows, cells** are counted in the built document, not in the source: a count from the source is a guess about how a browser expands it.
* **height** is the document height the browser laid out at that width, which is what a reader scrolls through. The phone height is larger because the tables and the digest wrap rather than scroll.
* **domInteractive, DOMContentLoaded, load** are read from the page's own navigation timing entry, in the browser, on a fresh profile per run.
* **full relayout** is the whole document laid out again - the body is hidden, shown, and its height read - which is the cost a scroll or a resize pays again. Median of 15 measurements of the widest capture at 1440px, range 7.6 to 25.5 ms.
* **screenshot delta** is wall-clock: the median time for the browser to write its first screenshot of the page (942 to 1006 ms over the runs) minus the same for an empty page (878 ms). It is a proxy, not a paint metric: this headless browser reports no paint entries at all - 0 in every run - so a first-paint figure here would be invented rather than measured. It also carries the browser's own start-up, which is why it is not a budget.
* The probe that reads these numbers is appended to a copy of the report, so the measured page carries 1611 extra bytes; the byte columns above are the report itself.

What the numbers say, every figure derived from the table:

* **The page is one file and 0 request(s).** 101,782 bytes compress to 13,146 (13%), and nothing else is fetched to draw it: no stylesheet, no script, no font, no image. A reader pays one round trip, and the page works offline and from a USB stick.
* **Layout is the cost, and it is under one frame.** A full relayout of the widest page is 10.9 ms at 1440px and 9.0 ms at 390px, against a 60Hz frame budget of 16.7 ms, and it is paid once for the document rather than per element: 2,791 elements and 1,768 cells are 57.6 bytes each, so the page is content rather than markup.
* **The scan is the wait, not the page.** Reaching DOMContentLoaded on the widest report takes 27 ms; the same capture's scan takes 487 ms in the table above, 18 times as long. Making the page faster would not shorten that wait, and this is the number that says so rather than a claim that it would.

`scripts/check_page_budget.py` holds these numbers to a budget - 16.7 ms for a relayout at each width, 32,768 bytes compressed, 4,096 elements, no external request - so a page that grows past what was measured fails the build instead of being noticed by a reader, and `scripts/check_performance_doc.py` fails when this section stops matching the record it is rendered from.
