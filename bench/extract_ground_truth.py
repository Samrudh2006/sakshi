#!/usr/bin/env python3
"""Turn malware-traffic-analysis.net exercise notes into indicator lists.

The notes files are the published answer for each exercise: the URLs, hosts
and hashes the analyst is expected to find. This script only parses them; it
never invents an indicator.
"""

import json
import os
import re
import sys

# Sites that appear in the notes as analysis/vendor references, not as
# indicators of the infection itself.
EXCLUDE = (
    "malware-traffic-analysis.net", "isc.sans.edu", "app.any.run", "tria.ge",
    "www.python.org", "python.org", "mega.nz", "virustotal.com", "hybrid-analysis.com",
    "urlscan.io", "github.com", "microsoft.com", "windows.com", "google.com",
    "cisa.gov", "mitre.org", "abuse.ch", "any.run", "joesandbox.com",
)

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b[a-f0-9]{64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)

TLDS = set("""com net org info xyz top pro cyou cc io ru su biz site online shop club icu vip
live app dev co click me ws pw tk ml ga cf gq in uk de fr br nl pl se no fi dk it es pt gr tr
jp cn kr tw hk sg my id ph vn th pk bd lk np ae sa il ir eg za ng ke gh ma ar mx cl pe ve ec
uy py bo tech store space website fun icu buzz monster quest rest bar sbs mom xxx lol""".split())

FILE_EXTS = set("""exe dll zip rar 7z js vbs ps1 php py txt doc docx pdf mp4 png jpg gif
bat cmd scr msi jar bin dat lnk hta""".split())


def _valid_domain(name):
    name = name.lower().strip(".")
    if name.count(".") < 1:
        return False
    labels = name.split(".")
    if labels[-1] not in TLDS:
        return False
    if labels[-1] in FILE_EXTS:
        return False
    if any(not label or len(label) > 63 for label in labels):
        return False
    if name.replace(".", "").isdigit():
        return False
    if IP_RE.match(name):
        return False
    if name.endswith(".php") or name.endswith(".js"):
        return False
    return True


def extract(text):
    urls = {u.rstrip(".,;") for u in URL_RE.findall(text)}
    domains = set()
    for url in urls:
        host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0]
        if host:
            domains.add(host.lower())
    for match in DOMAIN_RE.findall(text):
        domains.add(match.lower())
    ips = set(IP_RE.findall(text))
    hashes = {h.lower() for h in HASH_RE.findall(text)}
    domains = {d for d in domains if _valid_domain(d)}
    domains = {d for d in domains if not any(d.endswith(x) or d == x for x in EXCLUDE)}
    # "www.foo.com" and "foo.com" are the same indicator for our purposes.
    trimmed = set()
    for d in sorted(domains, key=len):
        if not any(d.endswith("." + t) or d.endswith(t) for t in trimmed):
            trimmed.add(d)
    domains = trimmed
    urls = {u for u in urls if not any(x in u.lower() for x in EXCLUDE)}
    return {"urls": sorted(urls), "domains": sorted(domains),
            "ips": sorted(ips), "sha256": sorted(hashes)}


def main(paths):
    out = {}
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        name = os.path.basename(path).replace(".txt", "")
        out[name] = extract(text)
        print("%-70s %d urls %d domains %d ips %d hashes"
              % (name, len(out[name]["urls"]), len(out[name]["domains"]),
                 len(out[name]["ips"]), len(out[name]["sha256"])))
    dest = os.path.join(os.path.dirname(__file__), "ground-truth", "mta-2026.json")
    # atomic-exempt: writes a fixture by hand; not run by the gate
    with open(dest, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print("wrote", dest)


if __name__ == "__main__":
    main(sys.argv[1:])
