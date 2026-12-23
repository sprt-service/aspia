#!/usr/bin/env python3
# Aspia Project
# Copyright (C) 2016-2026 Dmitry Chapyshev <dmitry@aspia.ru>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
"""Finds, checks and fills the secret slot in the image of aspia_client.exe.

The format is described in source/client/storage/SECRET_SLOT.md and in
source/client/storage/secret_slot_format.h. The password is read from the standard input or from a
file and is never printed, logged or put on a command line.

    aspia_secret_slot.py scan  FILE [--expect unpatched|valid]
    aspia_secret_slot.py patch IN OUT --password-stdin|--password-file FILE [--force]
    aspia_secret_slot.py verify FILE --password-stdin|--password-file FILE

Exit codes: 0 - done / as expected, 2 - the file or the slot is not as expected, 3 - the password
does not match (verify), 64 - wrong use.
"""

import argparse
import array
import hashlib
import json
import os
import struct
import sys
import tempfile
import zlib

# The marker is made of two parts, so that this file does not hold the text in full either.
MARKER = b"ASPIA_SECRET" + b"_SLOT_"
SLOT_SIZE = 128
VERSION_OFFSET = 18
STATE_OFFSET = 19
LENGTH_OFFSET = 20
RESERVED_OFFSET = 22
PAYLOAD_OFFSET = 24
PAYLOAD_SIZE = 96
CHECKSUM_OFFSET = 120
TAIL_OFFSET = 124
CHECKED = slice(VERSION_OFFSET, CHECKSUM_OFFSET)
STATE_EMPTY = 0
STATE_FILLED = 1

assert len(MARKER) == 18


# ------------------------------------------------------------------------------------------------
# The format
# ------------------------------------------------------------------------------------------------
def crc32(data):
    # zlib.crc32 is the same CRC-32 as in secret_slot_format.cc (IEEE, reflected, 0xFFFFFFFF).
    return zlib.crc32(data) & 0xFFFFFFFF


def good_text(password):
    """Strict UTF-8 without control characters (C0, DEL, C1) and without the text of the marker."""
    try:
        text = password.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False

    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return False

    return MARKER not in password


def parse_slot(slot):
    """Returns (status, password_bytes). status: 'unpatched', 'valid' or 'malformed'."""
    if len(slot) != SLOT_SIZE or slot[:18] != MARKER or slot[VERSION_OFFSET] != 1:
        return "malformed", None

    if any(slot[RESERVED_OFFSET:RESERVED_OFFSET + 2]) or any(slot[TAIL_OFFSET:]):
        return "malformed", None

    length = slot[LENGTH_OFFSET] | (slot[LENGTH_OFFSET + 1] << 8)
    checksum = struct.unpack_from("<I", slot, CHECKSUM_OFFSET)[0]

    if slot[STATE_OFFSET] == STATE_EMPTY:
        if length == 0 and checksum == 0 and not any(slot[PAYLOAD_OFFSET:PAYLOAD_OFFSET + PAYLOAD_SIZE]):
            return "unpatched", None
        return "malformed", None

    if slot[STATE_OFFSET] != STATE_FILLED or length == 0 or length > PAYLOAD_SIZE:
        return "malformed", None

    if any(slot[PAYLOAD_OFFSET + length:PAYLOAD_OFFSET + PAYLOAD_SIZE]):
        return "malformed", None

    if crc32(bytes(slot[CHECKED])) != checksum:
        return "malformed", None

    password = bytes(slot[PAYLOAD_OFFSET:PAYLOAD_OFFSET + length])
    if not good_text(password):
        return "malformed", None

    return "valid", password


def build_slot(password):
    slot = bytearray(SLOT_SIZE)
    slot[:18] = MARKER
    slot[VERSION_OFFSET] = 1
    slot[STATE_OFFSET] = STATE_FILLED
    slot[LENGTH_OFFSET:LENGTH_OFFSET + 2] = struct.pack("<H", len(password))
    slot[PAYLOAD_OFFSET:PAYLOAD_OFFSET + len(password)] = password
    slot[CHECKSUM_OFFSET:CHECKSUM_OFFSET + 4] = struct.pack("<I", crc32(bytes(slot[CHECKED])))
    return slot


# ------------------------------------------------------------------------------------------------
# PE
# ------------------------------------------------------------------------------------------------
MACHINES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}


def pe_info(data):
    """Returns a dict about the PE header, or None when the file is not a PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None

    machine = struct.unpack_from("<H", data, pe + 4)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        dirs_offset, count_offset = opt + 96, opt + 92
    elif magic == 0x20B:
        dirs_offset, count_offset = opt + 112, opt + 108
    else:
        return None

    checksum_offset = opt + 64
    count = struct.unpack_from("<I", data, count_offset)[0]
    security_offset, security_size = 0, 0
    if count > 4:
        security_offset, security_size = struct.unpack_from("<II", data, dirs_offset + 4 * 8)

    return {
        "machine": MACHINES.get(machine, hex(machine)),
        "checksum_offset": checksum_offset,
        "checksum": struct.unpack_from("<I", data, checksum_offset)[0],
        "signed": security_size != 0,
        "security_offset": security_offset,
        "security_size": security_size,
    }


def pe_checksum(data, checksum_offset):
    """The checksum of the image as CheckSumMappedFile counts it."""
    buf = bytearray(data)
    buf[checksum_offset:checksum_offset + 4] = b"\0\0\0\0"
    if len(buf) % 2:
        buf.append(0)

    words = array.array("H")
    words.frombytes(bytes(buf))
    if sys.byteorder == "big":
        words.byteswap()

    total = sum(words)
    total = (total & 0xFFFF) + (total >> 16)
    total = total + (total >> 16)
    total &= 0xFFFF
    return (total + len(data)) & 0xFFFFFFFF


# ------------------------------------------------------------------------------------------------
# The file
# ------------------------------------------------------------------------------------------------
def find_markers(data):
    offsets = []
    start = 0
    while True:
        at = data.find(MARKER, start)
        if at < 0:
            return offsets
        offsets.append(at)
        start = at + 1


def analyse(data):
    markers = find_markers(data)
    result = {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "markers": len(markers),
        "slot_offsets": markers,
        "pe": pe_info(data),
        "status": "malformed",
    }

    if len(markers) == 1 and markers[0] + SLOT_SIZE <= len(data):
        status, password = parse_slot(data[markers[0]:markers[0] + SLOT_SIZE])
        result["status"] = status
        if password is not None:
            result["password_length"] = len(password)
            # Only the length and the checksum of the slot are shown, never the text.
            result["slot_crc32"] = "%08x" % struct.unpack_from("<I", data, markers[0] + CHECKSUM_OFFSET)[0]

    return result


def read_password(args):
    if args.password_file:
        with open(args.password_file, "rb") as f:
            raw = f.read()
    else:
        raw = sys.stdin.buffer.read()

    if raw.startswith(b"\xEF\xBB\xBF"):
        raw = raw[3:]

    # One line break at the end is the way the password gets here; nothing else is cut.
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]

    return raw


def public(info):
    shown = dict(info)
    pe = shown.get("pe")
    if pe:
        shown["pe"] = {k: pe[k] for k in ("machine", "signed", "security_size") }
        shown["pe"]["checksum_set"] = pe["checksum"] != 0
    return shown


def cmd_scan(args):
    with open(args.file, "rb") as f:
        info = analyse(f.read())

    print(json.dumps(public(info), indent=1))

    if info["markers"] != 1:
        print("error: the marker is found %d times, it has to be exactly once" % info["markers"], file=sys.stderr)
        return 2

    if info["status"] == "malformed":
        print("error: the slot is damaged", file=sys.stderr)
        return 2

    if args.expect and info["status"] != args.expect:
        print("error: the slot is %s, %s was expected" % (info["status"], args.expect), file=sys.stderr)
        return 2

    return 0


def cmd_patch(args):
    with open(args.input, "rb") as f:
        data = bytearray(f.read())

    before = analyse(bytes(data))
    if before["markers"] != 1:
        print("error: the marker is found %d times, it has to be exactly once" % before["markers"], file=sys.stderr)
        return 2

    if before["status"] == "malformed":
        print("error: the slot is damaged, nothing is written", file=sys.stderr)
        return 2

    if before["status"] == "valid" and not args.force:
        print("error: the slot is filled already (the file is patched), use --force to fill it again", file=sys.stderr)
        return 2

    pe = before["pe"]
    if pe is None:
        print("error: the file is not a PE image", file=sys.stderr)
        return 2

    if pe["signed"]:
        print("error: the file has a signature, a patch would break it. Patch first, sign after.", file=sys.stderr)
        return 2

    password = read_password(args)
    slot = build_slot(password) if good_text(password) and 1 <= len(password) <= PAYLOAD_SIZE else None
    if slot is None:
        print("error: the password does not fit the slot (1..%d bytes of UTF-8, no control characters)" % PAYLOAD_SIZE,
              file=sys.stderr)
        return 2

    offset = before["slot_offsets"][0]
    data[offset:offset + SLOT_SIZE] = slot

    # A linker that wrote the checksum of the image gets the new one; zero stays zero.
    if pe["checksum"] != 0:
        data[pe["checksum_offset"]:pe["checksum_offset"] + 4] = struct.pack(
            "<I", pe_checksum(bytes(data), pe["checksum_offset"]))

    after = analyse(bytes(data))
    if after["markers"] != 1 or after["status"] != "valid" or after["password_length"] != len(password):
        print("error: the check of the result failed, nothing is written", file=sys.stderr)
        return 2

    # Nothing but the slot (and the checksum of the image) is different.
    with open(args.input, "rb") as f:
        original = f.read()

    allowed = set(range(offset, offset + SLOT_SIZE))
    if pe["checksum"] != 0:
        allowed |= set(range(pe["checksum_offset"], pe["checksum_offset"] + 4))

    if len(original) != len(data) or any(a != b and i not in allowed
                                         for i, (a, b) in enumerate(zip(original, data))
                                         if a != b):
        print("error: the result differs outside the slot, nothing is written", file=sys.stderr)
        return 2

    directory = os.path.dirname(os.path.abspath(args.output))
    fd, temp = tempfile.mkstemp(dir=directory, prefix=".slot-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(temp, 0o600)
        os.replace(temp, args.output)
    except BaseException:
        if os.path.exists(temp):
            os.unlink(temp)
        raise

    print(json.dumps({
        "patched": os.path.basename(args.output),
        "slot_offset": offset,
        "password_length": len(password),
        "sha256_before": before["sha256"],
        "sha256_after": after["sha256"],
        "size": after["size"],
        "pe_checksum_updated": pe["checksum"] != 0,
    }, indent=1))
    return 0


def cmd_verify(args):
    with open(args.file, "rb") as f:
        info = analyse(f.read())
        f.seek(0)
        data = f.read()

    if info["markers"] != 1 or info["status"] != "valid":
        print("error: no valid slot (markers=%d, status=%s)" % (info["markers"], info["status"]), file=sys.stderr)
        return 2

    offset = info["slot_offsets"][0]
    _, stored = parse_slot(data[offset:offset + SLOT_SIZE])
    if stored != read_password(args):
        print("mismatch")
        return 3

    print("match")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("file")
    scan.add_argument("--expect", choices=("unpatched", "valid"))
    scan.set_defaults(run=cmd_scan)

    patch = sub.add_parser("patch")
    patch.add_argument("input")
    patch.add_argument("output")
    patch.add_argument("--force", action="store_true")
    patch.set_defaults(run=cmd_patch)

    verify = sub.add_parser("verify")
    verify.add_argument("file")
    verify.set_defaults(run=cmd_verify)

    for p in (patch, verify):
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--password-stdin", action="store_true")
        group.add_argument("--password-file")

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
