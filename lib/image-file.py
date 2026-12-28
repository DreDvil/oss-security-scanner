#!/usr/bin/env python3
"""Read one regular file digest from a single Docker save tar without extracting it."""

import gzip
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import zlib

MIB = 1024 * 1024
MAX_TOTAL = 2048 * MIB
MAX_LAYER = 256 * MIB
MAX_FILE = 128 * MIB
MAX_MEMBERS = 100_000
REGULAR = (tarfile.REGTYPE, tarfile.AREGTYPE)


def require(ok):
    if not ok:
        raise ValueError("invalid or unsupported Docker image")


def safe_name(path):
    require(isinstance(path, str) and 0 < len(path) <= 4096 and "\\" not in path)
    require(not any(ord(c) < 32 for c in path))
    if path.startswith("./"):
        path = path[2:]
    parts = path.split("/")
    require(len(parts) <= 64 and all(p not in ("", ".", "..") for p in parts))
    return path


def json_object(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


class Layer:
    """Track uncompressed bytes, including tar padding, for Docker diff IDs."""

    def __init__(self, stream, limit):
        self.stream = stream
        self.limit = limit
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, n):
        data = self.stream.read(n)
        self.size += len(data)
        require(self.size <= self.limit)
        self.digest.update(data)
        return data

    def tell(self):
        return self.size


def consume(stream, size, digest=None):
    while size:
        data = stream.read(min(size, MIB))
        require(data)
        if digest:
            digest.update(data)
        size -= len(data)


def headers(stream):
    # Parse fixed-size headers only. Reject PAX/GNU extension records instead
    # of trusting names or sizes from additional unbounded metadata.
    seen = set()
    while True:
        block = stream.read(512)
        require(len(block) == 512)
        if block == bytes(512):
            require(stream.read(512) == bytes(512))
            while True:
                trailer = stream.read(MIB)
                if not trailer:
                    break
                require(not trailer.strip(b"\0"))
            require(stream.tell() % 512 == 0)
            return
        info = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        require(0 <= info.size <= MAX_LAYER and (info.type in REGULAR or info.size == 0))
        name = "." if info.isdir() and info.name == "." else safe_name(info.name)
        require(name not in seen and len(seen) < MAX_MEMBERS)
        seen.add(name)
        end = stream.tell() + ((info.size + 511) // 512) * 512
        yield name, info
        if isinstance(stream, Layer):
            require(stream.tell() <= end)
            consume(stream, end - stream.tell())
        else:
            stream.seek(end)


def read_image(archive, target):
    index = {}
    for name, info in headers(archive):
        require(info.isdir() or info.type in REGULAR)
        if not info.isdir():
            index[name] = (archive.tell(), info.size)

    def blob(name, cap):
        name = safe_name(name)
        offset, size = index[name]
        require(0 < size <= cap)
        archive.seek(offset)
        data = archive.read(size)
        require(len(data) == size)
        if name.startswith("blobs/sha256/"):
            require(hashlib.sha256(data).hexdigest() == name.split("/")[-1])
        return data

    manifest = json.loads(blob("manifest.json", MIB), object_pairs_hook=json_object)
    require(isinstance(manifest, list) and len(manifest) == 1)
    layers = manifest[0]["Layers"]
    require(isinstance(layers, list) and 0 < len(layers) <= 128)
    config = json.loads(blob(manifest[0]["Config"], 4 * MIB), object_pairs_hook=json_object)
    diff_ids = config["rootfs"]["diff_ids"]
    require(isinstance(diff_ids, list) and len(diff_ids) == len(layers))

    parents = set()
    whiteouts = set()
    prefix = ""
    for part in target.split("/"):
        require(not part.startswith(".wh."))
        whiteouts.update({prefix + ".wh." + part, prefix + ".wh..wh..opq"})
        prefix += part + "/"
        parents.add(prefix[:-1])
    parents.remove(target)

    selected = None
    remaining = MAX_TOTAL
    member_budget = MAX_MEMBERS
    symlinks = set()
    for name, diff_id in zip(layers, diff_ids):
        contents = blob(name, MAX_LAYER)
        source = io.BytesIO(contents)
        decoded = gzip.GzipFile(fileobj=source) if contents.startswith(b"\x1f\x8b") else source
        layer = Layer(decoded, min(remaining, MAX_LAYER))
        deleted = False
        replacement = None
        with decoded:
            for path, entry in headers(layer):
                member_budget -= 1
                require(member_budget >= 0)
                require(entry.type in REGULAR or entry.isdir() or entry.issym())
                # Never interpret a write through another name for a directory.
                # Keep rejecting these paths even after an apparent unlink.
                ancestor = path
                while "/" in ancestor:
                    ancestor = ancestor.rsplit("/", 1)[0]
                    require(ancestor not in symlinks)
                if entry.issym():
                    symlinks.add(path)
                require(not path.startswith(target + "/"))
                if path in whiteouts:
                    require(entry.type in REGULAR and entry.size == 0)
                    deleted = True
                elif path in parents:
                    require(entry.isdir())
                elif path == target:
                    require(entry.type in REGULAR and 0 < entry.size <= MAX_FILE)
                    digest = hashlib.sha256()
                    consume(layer, entry.size, digest)
                    replacement = digest.hexdigest()
        require("sha256:" + layer.digest.hexdigest() == diff_id)
        remaining -= layer.size
        # Whiteouts only hide lower layers, irrespective of entry order.
        if replacement or deleted:
            selected = replacement
    require(selected)
    return selected


def main():
    archive, path = sys.argv[1:]
    require(path.startswith("/") and "/" + safe_name(path[1:]) == path)
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(archive, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= MAX_TOTAL)
        digest = read_image(stream, path[1:])
    print(json.dumps({"path": path, "sha256": digest}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, tarfile.TarError, RecursionError, zlib.error):
        sys.exit("Unable to verify a unique regular file in this Docker image.")
