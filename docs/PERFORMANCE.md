# Where a scan spends its time

Measured by `bench/profile_phases.py` on AMD EPYC 9655P 96-Core Processor, Python 3.10.12, warm page cache, median of 3 runs per phase. Regenerate with that script; this file is written from its output, not by hand.

| capture | packets | read | decode | handle | run | findings | html | json |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 10,172 | 22.9 ms | 66.2 ms | 39.7 ms | 128.7 ms | 0.9 ms | 0.7 ms | 6.3 ms |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 39,565 | 98.6 ms | 254.5 ms | 107.7 ms | 460.8 ms | 0.9 ms | 0.9 ms | 5.6 ms |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 45,934 | 116.9 ms | 285.1 ms | 109.3 ms | 511.4 ms | 1.7 ms | 1.3 ms | 11.3 ms |

Per packet, which is what the phases actually scale with:

| capture | bytes/packet | us/packet | MB/s on disk | decode share of the run |
| --- | ---: | ---: | ---: | ---: |
| `2026-08-10-traffic.pcap` | 845 | 12.66 | 67 | 51% |
| `2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap` | 1,203 | 11.65 | 103 | 55% |
| `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` | 1,099 | 11.13 | 99 | 56% |

What the split says, every figure derived from the table above:

* **Decoding is the run.** 51% to 56% of a scan; reading the file is 18% to 23% and protocol handling 21% to 31%. Findings, the HTML report and the JSON payload together are 2% to 6% - the report is not what a scan costs.
* **The time scales with packets, not with bytes.** 11.1 to 12.7 microseconds per packet across captures whose bytes per packet run 845 to 1,203, while MB/s on disk moves 67 to 103 for the same code: the same work described per byte looks faster on a capture with larger packets. A 50 MB figure is bytes on disk; the cost is per packet.
* **The report is not the cost.** Findings, HTML and JSON take 7.4 to 14.3 ms even at 538,390 bytes of JSON output, so making the report faster would not move a scan.

`handle` is a residual - the run minus `read` and `decode` - so it carries the noise of both, which is why its share moves more between runs than the other two. `read` and `decode` are measured on their own passes over the same file.
