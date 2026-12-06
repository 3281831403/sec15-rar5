"""Public smoke tests for the RAR5 header reader."""

from __future__ import annotations

import hashlib

import pytest

from rar5 import (
    STAGES,
    chunk_crc,
    crypt_check,
    header_crc,
    parse_file,
    parse_header,
    profile,
    run_archive,
)


def file_block(
    name="pkg/a.bin",
    method="normal",
    packed=100,
    unpacked=200,
    mode="regular",
    target="",
    flags=0,
):
    return {
        "type": "file",
        "name": name,
        "method": method,
        "packed": packed,
        "unpacked": unpacked,
        "sha256": hashlib.sha256(name.encode("ascii")).hexdigest(),
        "mode": mode,
        "target": target,
        "flags": flags,
    }


def main_block(dict_size=1 << 20, flags=0):
    return {
        "type": "main",
        "dict_size": dict_size,
        "flags": flags,
        "crc": chunk_crc("main", dict_size, flags),
    }


def crypt_block(password="Abcdefgh1234!x", salt="ab" * 16, kdf_iter=1 << 16):
    return {
        "type": "crypt",
        "algo": "aes256",
        "kdf_iter": kdf_iter,
        "salt": salt,
        "password": password,
        "check": crypt_check(salt, kdf_iter, password),
    }


def archive(blocks, version=4, flags=0):
    return {
        "header": {
            "format": 5,
            "version": version,
            "flags": flags,
            "crc": header_crc(version, flags),
        },
        "blocks": blocks,
    }


def test_profile_and_main_position():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["dict_sizes"][0] == 1 << 17
    assert prof["dict_sizes"][-1] == 1 << 26
    assert prof["max_blocks"] == 32
    assert parse_header(archive([])["header"]) == {"format": 5, "version": 4, "flags": 0}
    moved = archive(
        [file_block(name="pkg/a.bin", packed=150, unpacked=200), main_block()]
    )
    out = run_archive(moved)
    assert out["state"] == "rejected" and out["stage"] == "main"


def test_header_check_word_binds_flags():
    assert header_crc(4, 0x0100) != header_crc(4, 0)
    tampered = archive([main_block()], flags=0x0100)
    tampered["header"]["crc"] = header_crc(4, 0)
    with pytest.raises(ValueError):
        parse_header(tampered["header"])


def test_duplicate_entries_strict_and_tolerant():
    first = file_block(name="pkg/tool.bin", packed=10, unpacked=20)
    second = file_block(name="pkg/tool.bin", packed=30, unpacked=40)
    document = archive([main_block(), first, second])
    strict = run_archive(document)
    assert strict["state"] == "rejected" and strict["stage"] == "plan"
    tolerant = run_archive(document, policy="tolerant")
    assert tolerant["state"] == "accepted"
    assert [entry["unpacked"] for entry in tolerant["entries"]] == [20]
    assert tolerant["duplicates"] == ["pkg/tool.bin"]


def test_names_and_size_pairing():
    with pytest.raises(ValueError):
        parse_file(file_block(name="pkg/" + "a" * 41, packed=1, unpacked=1))
    with pytest.raises(ValueError):
        parse_file(file_block(name="pkg/ok.bin", method="best", packed=90, unpacked=80))
    assert (
        parse_file(file_block(name="pkg/ok.bin", method="best", packed=80, unpacked=80))[
            "unpacked"
        ]
        == 80
    )


def test_plan_output_and_link_escape():
    escape = file_block(
        name="pkg/link", method="store", packed=0, unpacked=0, mode="symlink", target="../etc/passwd"
    )
    with pytest.raises(ValueError):
        parse_file(escape)
    document = archive([main_block(), file_block(name="pkg/a.bin", packed=100, unpacked=200)])
    out = run_archive(document)
    assert out["state"] == "accepted" and out["total"] == 200
    assert [entry["name"] for entry in out["entries"]] == ["pkg/a.bin"]
    assert out["dict_size"] == 1 << 20 and out["encrypted"] is False