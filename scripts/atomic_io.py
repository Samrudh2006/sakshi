"""Write a file so that a killed run leaves either the old file or the new one, never half.

A page written with open(path, "w") is truncated first and filled second. A run killed in
between leaves a prefix of the new text: not an empty file, which is obvious, but a page that
still draws its header and has lost its footer and its console script - plausible, wrong, and
committed. Measured elsewhere at 5 of 5 rounds.

The fix is the oldest one there is: write a temporary file beside the target, flush it to disk,
then rename it over the target. os.replace is atomic within a filesystem, so a reader sees the
old file or the new one.

    from atomic_io import write_text, write_json
    write_text(path, text)
    write_json(path, document, indent=1)
"""
from __future__ import annotations

import json
import os
import tempfile


def _replace_with(path: str, chunks) -> None:
    folder = os.path.dirname(os.path.abspath(path)) or "."
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=folder, delete=False,
                                         prefix=".tmp-", suffix=os.path.basename(path))
    try:
        with handle:
            for chunk in chunks:
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(handle.name, path)
    except BaseException:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise


def write_text(path: str, text: str) -> None:
    _replace_with(path, [text])


def write_json(path: str, document, indent: int = 1, sort_keys: bool = False) -> None:
    """sort_keys is passed through because a caller that re-records a pinned baseline needs the
    file to come out key-sorted whatever order the document was built in - the same bytes for the
    same content. Refusing the keyword made check_decoder_equivalence.py --write crash on its own
    documented re-record route, which is a guard that cannot be re-recorded, not a guard."""
    _replace_with(path, [json.dumps(document, indent=indent, default=str, sort_keys=sort_keys), "\n"])


def write_bytes(path: str, data: bytes) -> None:
    """The same guarantee for a binary file: a fixture, a module copy, a capture slice."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    handle = tempfile.NamedTemporaryFile("wb", dir=folder, delete=False, prefix=".tmp-",
                                         suffix=os.path.basename(path))
    try:
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(handle.name, path)
    except BaseException:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise
