# Prior art, studied at source

The tools below were read at their repositories (README, code layout, issue tracker) before the
design was fixed. The point of this page is to be exact about what each one does and what it
leaves to the analyst, because "ours has more features" is not a measurement.

| tool | what it is | how you run it | what it reports about traffic it did not parse |
| --- | --- | --- | --- |
| [SO-CRATES](https://github.com/dougburks/so-crates) (644 stars, Python) | Standalone web application for pcap, logs, email and binaries. Detection comes from Suricata rules, with tshark "adding the protocols Suricata doesn't parse", plus YARA and Sigma. | Docker, Podman or an OhMyDebn host (per so-crates.org/installation) | Nothing. Coverage is whatever the Suricata ruleset sees; the interface shows alerts, metadata, transcripts and hexdumps, not an account of bytes that were skipped. |
| [pcap-hunter](https://github.com/ninedter/pcap-hunter) (183 stars, Python 3.13) | Threat-hunting workbench: Zeek + tshark pipeline, C2/beacon detection, JA3, MITRE mapping, optional OSINT and LLM reports, React frontend. | "Docker is the supported way to run the workbench"; the image compiles Zeek and TShark | Nothing. Findings and exports come from the Zeek/tshark outputs; there is no per-stream statement of what those engines could not read. |
| [Forensis](https://github.com/wahidhendrawan/Forensis) (0 stars, Python) | Threat analysis and forensics platform with log and network analyzers, memory triage, Sigma correlation, MFA admin. | docker-compose | Nothing published about unparsed traffic. |
| `socmat-copilot` | No public repository found under that name at the time of writing (GitHub search, 2026-12-24). | - | - |
| `vlair` | No public repository found under that name at the time of writing (GitHub search returned unrelated projects). | - | - |
| plain tshark / Zeek wrappers | The common shape: run `tshark -z conv,tcp` or read `conn.log`, print top talkers. | tshark or Zeek installed | The engines do report "Data" or `conn.log` gaps, but a wrapper that prints conversations says nothing about the rest of the bytes. |

## What that leaves open

Every tool above depends on an external engine (Docker image, Zeek, tshark, Suricata) and none of
them answers the question an analyst asks after a quiet report: *what did the tool not read?*

Three things follow, and they are what sakshi is built to do:

1. **Run with nothing installed.** Pure Python standard library, one command, on Windows, Linux,
   Kali and Termux. No Docker, no Zeek, no tshark. Measured by CI on three operating systems.
2. **Account for every byte.** Header, inspected, encrypted, or unread with a reason, reconciled
   against the packet bytes and the file size with a printed delta.
3. **Cite the packets.** Every finding carries packet numbers, stream keys or byte offsets, so a
   claim can be checked by someone else.

## What sakshi does not do, and does not pretend to

- It does not replace tshark or Zeek as a dissector. Its protocol coverage is narrower on purpose:
  what it does parse, it accounts for.
- It has no signature engine and no threat-intelligence feed, so it will not name a malware family.
- Its DGA, tunnelling and beaconing detectors are heuristics with published weights, not verdicts.
