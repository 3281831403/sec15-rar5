"""RAR5 archive header validation and extraction planning."""

from __future__ import annotations

import hashlib

ERROR = "invalid rar5 archive"
STAGES = ("signature", "main", "crypt", "file", "service", "plan")
POLICIES = ("strict", "tolerant")
DEFAULT_POLICY = "strict"
METHODS = ("store", "fast", "normal", "best")
SERVICE_KINDS = ("CMT", "ACL", "QO")
BLOCK_TYPES = ("main", "crypt", "file", "service", "end")
DICT_SIZES = tuple(1 << shift for shift in range(17, 27))
MAX_BLOCKS = 32
MAX_NAME = 96
MAX_SEGMENT = 40
MAX_PACKED = 16 << 20
MAX_TOTAL = 48 << 20
MIN_PASSWORD = 12
MAX_PASSWORD = 64
PASSWORD_CLASSES = 3
HEX = frozenset("0123456789abcdef")
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def chunk_crc(*parts):
    """Derive the eight hex digit check word of one canonical field tuple."""
    material = "|".join(str(part) for part in parts)
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:8]


def header_crc(version, flags):
    """Check word of the archive signature header."""
    return chunk_crc(5, _uint(version, 0, 99), _uint(flags, 0, 0xFFFF))


def password_digest(password):
    """Digest the passphrase without keeping the clear text."""
    text = _text(password, MIN_PASSWORD, MAX_PASSWORD)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _password_classes(password):
    seen = 0
    for char in password:
        if "a" <= char <= "z":
            seen |= 1
        elif "A" <= char <= "Z":
            seen |= 2
        elif "0" <= char <= "9":
            seen |= 4
        else:
            seen |= 8
    return bin(seen).count("1")


def crypt_check(salt, kdf_iter, password):
    """Check word binding salt, work factor and passphrase."""
    return chunk_crc(
        "crypt",
        _hex(salt, 32),
        _uint(kdf_iter, 1, 1 << 24),
        password_digest(password),
    )


def _name(value):
    text = _text(value, 1, MAX_NAME)
    if text != text.lower():
        raise ValueError(ERROR)
    if text.startswith("/") or text.endswith("/") or "//" in text:
        raise ValueError(ERROR)
    for part in text.split("/"):
        if not 1 <= len(part) <= MAX_SEGMENT:
            raise ValueError(ERROR)
        if part in (".", ".."):
            raise ValueError(ERROR)
        if any(char not in NAME_CHARS for char in part):
            raise ValueError(ERROR)
    return text


def _link(value):
    text = _text(value, 1, MAX_NAME)
    if text.startswith("/"):
        raise ValueError(ERROR)
    pieces = text.split("/")
    for part in pieces:
        if not 1 <= len(part) <= MAX_SEGMENT:
            raise ValueError(ERROR)
        if part == "..":
            raise ValueError(ERROR)
        if any(char not in NAME_CHARS for char in part):
            raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Expose the vocabulary and the budgets of the archive reader."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "methods": list(METHODS),
        "service_kinds": list(SERVICE_KINDS),
        "block_types": list(BLOCK_TYPES),
        "dict_sizes": list(DICT_SIZES),
        "max_blocks": MAX_BLOCKS,
        "max_total": MAX_TOTAL,
    }


def parse_header(document):
    """Validate the signature header of the archive."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"format", "version", "flags", "crc"}:
        raise ValueError(ERROR)
    if document["format"] != 5:
        raise ValueError(ERROR)
    version = _uint(document["version"], 0, 99)
    flags = _uint(document["flags"], 0, 0xFFFF)
    _hex(document["crc"], 8)
    if document["crc"] != header_crc(version, flags):
        raise ValueError(ERROR)
    return {"format": 5, "version": version, "flags": flags}


def parse_crypt(block):
    """Validate one encryption header and its derived check word."""
    if not isinstance(block, dict):
        raise ValueError(ERROR)
    if set(block) != {"type", "algo", "kdf_iter", "salt", "password", "check"}:
        raise ValueError(ERROR)
    if block["type"] != "crypt":
        raise ValueError(ERROR)
    if block["algo"] != "aes256":
        raise ValueError(ERROR)
    kdf_iter = _uint(block["kdf_iter"], 1, 1 << 24)
    if kdf_iter not in (1 << 15, 1 << 16, 1 << 20):
        raise ValueError(ERROR)
    salt = _hex(block["salt"], 32)
    password = _text(block["password"], MIN_PASSWORD, MAX_PASSWORD)
    if _password_classes(password) < PASSWORD_CLASSES:
        raise ValueError(ERROR)
    if _hex(block["check"], 8) != crypt_check(salt, kdf_iter, password):
        raise ValueError(ERROR)
    return {"algo": "aes256", "kdf_iter": kdf_iter, "salt": salt, "check": block["check"]}


def parse_file(block):
    """Validate one file block, including method and size pairing."""
    if not isinstance(block, dict):
        raise ValueError(ERROR)
    expected = {"type", "name", "method", "packed", "unpacked", "sha256", "mode", "target", "flags"}
    if set(block) != expected:
        raise ValueError(ERROR)
    if block["type"] != "file":
        raise ValueError(ERROR)
    name = _name(block["name"])
    method = block["method"]
    if method not in METHODS:
        raise ValueError(ERROR)
    packed = _uint(block["packed"], 0, MAX_PACKED)
    unpacked = _uint(block["unpacked"], 0, MAX_PACKED)
    digest = _hex(block["sha256"], 64)
    flags = _uint(block["flags"], 0, 0xFFFF)
    mode = block["mode"]
    if mode == "regular":
        if block["target"] != "":
            raise ValueError(ERROR)
        if method == "store":
            if packed != unpacked:
                raise ValueError(ERROR)
        elif packed > unpacked:
            raise ValueError(ERROR)
        return {
            "name": name,
            "method": method,
            "packed": packed,
            "unpacked": unpacked,
            "sha256": digest,
            "mode": mode,
            "target": "",
            "flags": flags,
        }
    if mode != "symlink":
        raise ValueError(ERROR)
    if method != "store":
        raise ValueError(ERROR)
    if packed != 0 or unpacked != 0:
        raise ValueError(ERROR)
    target = _link(block["target"])
    return {
        "name": name,
        "method": method,
        "packed": packed,
        "unpacked": unpacked,
        "sha256": digest,
        "mode": mode,
        "target": target,
        "flags": flags,
    }


def parse_service(block, previous):
    """Validate one service block against the file block it annotates."""
    if not isinstance(block, dict):
        raise ValueError(ERROR)
    if set(block) != {"type", "kind", "ref", "offset", "flags"}:
        raise ValueError(ERROR)
    if block["type"] != "service":
        raise ValueError(ERROR)
    kind = block["kind"]
    if kind not in SERVICE_KINDS:
        raise ValueError(ERROR)
    flags = _uint(block["flags"], 0, 3)
    offset = _uint(block["offset"], 0, 1 << 40)
    ref = _name(block["ref"])
    if previous is None or ref != previous["name"]:
        raise ValueError(ERROR)
    if kind == "QO":
        if offset % 512:
            raise ValueError(ERROR)
    elif offset != 0:
        raise ValueError(ERROR)
    return {"kind": kind, "ref": ref, "offset": offset, "flags": flags}


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "entries": [],
        "total": 0,
        "digest": "",
        "duplicates": [],
        "policy": policy,
    }


def run_archive(document, policy=DEFAULT_POLICY):
    """Walk signature, main, crypt, file, service and plan in order."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict) or set(document) != {"header", "blocks"}:
        raise ValueError(ERROR)
    blocks = document["blocks"]
    if not isinstance(blocks, list) or not 1 <= len(blocks) <= MAX_BLOCKS:
        raise ValueError(ERROR)
    try:
        header = parse_header(document["header"])
    except (ValueError, TypeError, KeyError):
        return _reject("signature", "header_check", policy)
    try:
        for block in blocks:
            if not isinstance(block, dict) or block.get("type") not in BLOCK_TYPES:
                raise ValueError(ERROR)
        mains = [block for block in blocks if block["type"] == "main"]
        if len(mains) != 1 or blocks[0] is not mains[0]:
            raise ValueError(ERROR)
        flags = _uint(mains[0]["flags"], 0, 0xFFFF)
        dict_size = _uint(mains[0]["dict_size"], 1, 1 << 26)
        if dict_size not in DICT_SIZES:
            raise ValueError(ERROR)
        if mains[0]["crc"] != chunk_crc("main", dict_size, flags):
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("main", "main_header", policy)
    try:
        crypts = [
            (index, block)
            for index, block in enumerate(blocks)
            if block["type"] == "crypt"
        ]
        if len(crypts) > 1:
            raise ValueError(ERROR)
        crypt = parse_crypt(crypts[0][1]) if crypts else None
        if crypts:
            first_file = next(
                (index for index, block in enumerate(blocks) if block["type"] == "file"),
                len(blocks),
            )
            if crypts[0][0] > first_file:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("crypt", "crypt_header", policy)
    try:
        files = []
        for index, block in enumerate(blocks):
            if block["type"] != "file":
                continue
            parsed = parse_file(block)
            encrypted = bool(parsed["flags"] & 0x0002)
            if crypt is not None and not encrypted:
                raise ValueError(ERROR)
            if crypt is None and encrypted:
                raise ValueError(ERROR)
            files.append((index, parsed))
    except (ValueError, TypeError, KeyError):
        return _reject("file", "file_header", policy)
    try:
        for index, block in enumerate(blocks):
            if block["type"] != "service":
                continue
            previous = None
            for seen_index, parsed in files:
                if seen_index < index:
                    previous = parsed
            parse_service(block, previous)
    except (ValueError, TypeError, KeyError):
        return _reject("service", "service_header", policy)
    entries = []
    seen = {}
    duplicates = []
    total = 0
    try:
        for _, parsed in files:
            if parsed["name"] in seen:
                if parsed["name"] not in duplicates:
                    duplicates.append(parsed["name"])
                continue
            seen[parsed["name"]] = len(entries)
            entries.append(parsed)
        if duplicates and policy == "strict":
            raise ValueError(ERROR)
        total = sum(item["unpacked"] for item in entries)
        if total > MAX_TOTAL:
            raise ValueError(ERROR)
        count = len(entries)
        if count == 0:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("plan", "plan_conflict", policy)
    material = "|".join(
        "%s:%d:%s" % (item["name"], item["unpacked"], item["sha256"]) for item in entries
    )
    return {
        "state": "accepted",
        "stage": "plan",
        "reason": "",
        "stages": list(STAGES),
        "entries": [
            {
                "name": item["name"],
                "mode": item["mode"],
                "method": item["method"],
                "unpacked": item["unpacked"],
                "sha256": item["sha256"],
                "target": item["target"],
            }
            for item in entries
        ],
        "total": total,
        "digest": hashlib.sha256(material.encode("ascii")).hexdigest(),
        "duplicates": duplicates,
        "policy": policy,
        "version": header["version"],
        "dict_size": dict_size,
        "encrypted": crypt is not None,
    }