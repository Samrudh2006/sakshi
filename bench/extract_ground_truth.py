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


# A published file hash is a hash the notes label as one. Any other 64-hex run is
# something else that happens to be 64 hex characters long - a visitor id, a campaign
# identifier inside a command line, a URL query parameter - and counting one as a
# published hash invents a file the exercise never published.
LABEL_RE = re.compile(r"sha-?256\s*hash\s*:\s*([a-f0-9]{64})", re.I)
SECTION_RE = re.compile(r"^([A-Z][A-Z0-9 ,\-()/]*):\s*$")
FIELD_RE = re.compile(r"^-\s*([A-Za-z ]+?)\s*:\s*(.+?)\s*$")


def labelled_files(text):
    """The files the notes state, each with the fields the notes give beside it.

    A record is only made where the text labels a hash as a SHA-256 hash. The
    section heading above it ("DOWNLOADED FILE:", "EXTRACTED MALWARE:") and the
    fields below it ("File name:", "File size:", "File type:", "File location:")
    are kept with it, so a hash can be asked about on its own terms instead of
    being one string in a sorted list.
    """
    records, seen, section, current = [], set(), None, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            current = None
            continue
        match = LABEL_RE.search(line)
        if match:
            digest = match.group(1).lower()
            if digest not in seen:
                seen.add(digest)
                current = {"sha256": digest, "section": section}
                records.append(current)
            continue
        heading = SECTION_RE.match(line)
        if heading:
            section = heading.group(1).strip()
            current = None
            continue
        field = FIELD_RE.match(line)
        if field and current is not None:
            key, value = field.group(1).strip().lower(), field.group(2).strip()
            if key in ("file name", "name"):
                current["name"] = value
            elif key == "file size":
                current["size"] = value
            elif key == "file type":
                current["type"] = value
            elif key == "file location":
                current["location"] = value
    return records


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
    records = labelled_files(text)
    labelled = {r["sha256"] for r in records}
    return {"urls": sorted(urls), "domains": sorted(domains), "ips": sorted(ips),
            "sha256": sorted(labelled), "files": records,
            "unlabelled": sorted(hashes - labelled)}


def main(paths):
    out = {}
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        name = os.path.basename(path).replace(".txt", "")
        out[name] = extract(text)
        print("%-70s %d urls %d domains %d ips %d labelled hashes %d unlabelled"
              % (name, len(out[name]["urls"]), len(out[name]["domains"]),
                 len(out[name]["ips"]), len(out[name]["sha256"]),
                 len(out[name]["unlabelled"])))
    dest = os.path.join(os.path.dirname(__file__), "ground-truth", "mta-2026.json")
    # atomic-exempt: writes a fixture by hand; not run by the gate
    with open(dest, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print("wrote", dest)


if __name__ == "__main__":
    main(sys.argv[1:])
