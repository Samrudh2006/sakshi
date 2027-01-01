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
