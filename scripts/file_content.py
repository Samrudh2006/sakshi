"""Compare two files by what they say, not by the bytes their checkout happens to hold.

The fault this exists for, measured in another repository this morning: a guard compared the bytes
served over loopback with the bytes of a commit's blob. On Windows the working tree holds CRLF and
the blob holds LF, so every text file "differed" and the guard reported a page that was not the
commit's - green on Linux and macOS, red only on the leg nobody ran locally. The same author had
fixed that fault four hours earlier in a different guard and reintroduced it in new code.

So: text is compared with line endings normalised on both sides; anything that is not UTF-8, or
carries a NUL in its first 8 KB, is compared as raw bytes, because a binary must never be
normalised into something a reader does not download.
"""
from __future__ import annotations


def is_text(data: bytes) -> bool:
    """Whether these bytes are text: no NUL in the first 8 KB, and valid UTF-8."""
    if b"\x00" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def normalise(data: bytes) -> bytes:
    """The bytes with line endings normalised to LF, for text only."""
    if not is_text(data):
        return data
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def same_content(a: bytes, b: bytes) -> bool:
    """Whether two files say the same thing, whatever their line endings."""
    if a == b:
        return True
    if is_text(a) and is_text(b):
        return normalise(a) == normalise(b)
    return False


def describe(a: bytes, b: bytes) -> str:
    """A sentence naming what differs, and whether the difference is line endings or content."""
    if a == b:
        return "identical"
    if is_text(a) and is_text(b):
        if normalise(a) == normalise(b):
            return "the same content with different line endings"
        return "different content (%d vs %d bytes)" % (len(b), len(a))
    return "different bytes (%d vs %d)" % (len(b), len(a))
