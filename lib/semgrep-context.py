"""Content keys for comparing Semgrep locations across line-number changes."""
import hashlib
import json
import os
import stat
from collections import defaultdict


MAX_BYTES = 1_000_000  # Semgrep's default target size limit


def source_lines(root, path):
    parts = path.removeprefix("/src/").removeprefix("./").split("/")
    if any(part in ("", ".", "..") for part in parts):
        return []
    # Refuse symlinks at every level, including the final file. Nonblocking
    # open also avoids waiting on a FIFO before the regular-file check.
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                return []
            data = stream.read(MAX_BYTES + 1)
            return data.splitlines() if len(data) <= MAX_BYTES else []
    finally:
        os.close(directory)


def contexts(results, root="/src"):
    # Read each file once, retaining only its hashes between files. Keep
    # duplicate matches in order so comparisons can account for multiplicity.
    files = defaultdict(list)
    for i, row in enumerate(results):
        if (isinstance(row, dict) and isinstance(row.get("path"), str)
                and isinstance(row.get("check_id"), str) and row["check_id"]):
            files[row["path"]].append((i, row))
    output = [None] * len(results)
    for path, matches in files.items():
        try:
            lines = source_lines(root, path)
        except (OSError, ValueError):
            continue
        hashes = {}
        for i, row in matches:
            start, end = row.get("start"), row.get("end") or {}
            if not isinstance(start, dict) or not isinstance(end, dict):
                continue
            first = start.get("line")
            last = end.get("line", first)
            if type(first) is not int or type(last) is not int:
                continue
            if last > first and end.get("col") == 1:  # exclusive end
                last -= 1
            if not 1 <= first <= last <= len(lines):
                continue
            if (first, last) not in hashes:
                span = b"\n".join(lines[first - 1:last])
                if not span.strip():
                    continue
                hashes[first, last] = "v1:" + hashlib.sha256(span).hexdigest()
            output[i] = dict(check_id=row["check_id"], path=path, start=start,
                             context_id=hashes[first, last])
    return [record for record in output if record]


if __name__ == "__main__":
    with open("/matches.json", "rb") as matches:
        print(json.dumps(contexts(json.load(matches)["results"])))
