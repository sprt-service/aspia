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
"""Tests of aspia_secret_slot.py on a made-up PE image. No real password is used anywhere."""

import contextlib
import io
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aspia_secret_slot as tool  # noqa: E402

DUMMY = b"TEST-ONLY-not-a-real-password-0123"

# The slots that secret_slot_format.cc makes for the same inputs (printed by the C++ code).
CPP_EMPTY = bytes.fromhex(
    "41535049415f5345435245545f534c4f545f0100" + "00" * 108)
CPP_FILLED = bytes.fromhex(
    "41535049415f5345435245545f534c4f545f010122000000"
    "544553542d4f4e4c592d6e6f742d612d7265616c2d70617373776f72642d30313233"
    + "00" * 62 + "67541f3900000000")


def make_pe(machine=0x8664, slots=1, signed=False, checksum=True, magic=0x20B):
    """A small but well-formed PE image with |slots| empty slots in its data."""
    pe_offset = 0x80
    opt_size = 0xF0 if magic == 0x20B else 0xE0
    image = bytearray(0x1000)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe_offset + 4, machine, 0, 0, 0, 0, opt_size, 0x22)

    opt = pe_offset + 24
    struct.pack_into("<H", image, opt, magic)
    dirs_offset = opt + (112 if magic == 0x20B else 96)
    struct.pack_into("<I", image, dirs_offset - 4, 16)

    for index in range(slots):
        slot = bytearray(tool.SLOT_SIZE)
        slot[:18] = tool.MARKER
        slot[18] = 1
        at = 0x400 + index * 0x100
        image[at:at + tool.SLOT_SIZE] = slot

    if signed:
        struct.pack_into("<II", image, dirs_offset + 4 * 8, 0x800, 0x200)

    if checksum:
        info = tool.pe_info(bytes(image))
        struct.pack_into("<I", image, info["checksum_offset"],
                         tool.pe_checksum(bytes(image), info["checksum_offset"]))

    return bytes(image)


class Run:
    """Runs the tool in the process, with the given bytes as the standard input."""

    def __init__(self, *args, stdin=b""):
        out, err = io.StringIO(), io.StringIO()
        old_stdin = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.code = tool.main(list(args))
        finally:
            sys.stdin = old_stdin
        self.out, self.err = out.getvalue(), err.getvalue()


class SecretSlotToolTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    # The format is the same in the C++ code and in the tool.
    def test_the_slots_are_the_same_as_the_cpp_ones(self):
        self.assertEqual(bytes(tool.build_slot(DUMMY)), CPP_FILLED)
        self.assertEqual(tool.parse_slot(CPP_FILLED), ("valid", DUMMY))
        self.assertEqual(tool.parse_slot(CPP_EMPTY), ("unpatched", None))

    def test_scan_of_an_unpatched_image(self):
        exe = self.write("a.exe", make_pe())
        run = Run("scan", exe, "--expect", "unpatched")
        self.assertEqual(run.code, 0, run.err)
        self.assertIn('"markers": 1', run.out)
        self.assertIn('"status": "unpatched"', run.out)

    def test_scan_expecting_the_wrong_state_fails(self):
        exe = self.write("a.exe", make_pe())
        self.assertEqual(Run("scan", exe, "--expect", "valid").code, 2)

    def test_two_markers_are_refused(self):
        exe = self.write("a.exe", make_pe(slots=2))
        self.assertEqual(Run("scan", exe).code, 2)
        run = Run("patch", exe, self.path("b.exe"), "--password-stdin", stdin=DUMMY)
        self.assertEqual(run.code, 2)
        self.assertFalse(os.path.exists(self.path("b.exe")))

    def test_no_marker_is_refused(self):
        exe = self.write("a.exe", make_pe(slots=0))
        self.assertEqual(Run("scan", exe).code, 2)

    def test_patch_fills_only_the_slot_and_the_checksum(self):
        original = make_pe()
        exe = self.write("a.exe", original)
        out = self.path("b.exe")

        run = Run("patch", exe, out, "--password-stdin", stdin=DUMMY + b"\r\n")
        self.assertEqual(run.code, 0, run.err)
        self.assertNotIn(DUMMY.decode(), run.out + run.err)

        patched = self.read("b.exe")
        self.assertEqual(len(patched), len(original))

        info = tool.analyse(patched)
        self.assertEqual((info["markers"], info["status"], info["password_length"]), (1, "valid", len(DUMMY)))

        slot_at = info["slot_offsets"][0]
        pe = tool.pe_info(patched)
        allowed = set(range(slot_at, slot_at + tool.SLOT_SIZE)) | \
            set(range(pe["checksum_offset"], pe["checksum_offset"] + 4))
        changed = {i for i, (a, b) in enumerate(zip(original, patched)) if a != b}
        self.assertTrue(changed and changed <= allowed)

        # The checksum of the image is the right one for the new content.
        self.assertEqual(pe["checksum"], tool.pe_checksum(patched, pe["checksum_offset"]))
        self.assertNotEqual(pe["checksum"], tool.pe_info(original)["checksum"])

        # The original is not touched.
        self.assertEqual(self.read("a.exe"), original)

    def test_zero_checksum_stays_zero(self):
        exe = self.write("a.exe", make_pe(checksum=False))
        out = self.path("b.exe")
        self.assertEqual(Run("patch", exe, out, "--password-stdin", stdin=DUMMY).code, 0)
        self.assertEqual(tool.pe_info(self.read("b.exe"))["checksum"], 0)

    def test_every_machine_and_both_pe_forms(self):
        for machine, magic in ((0x014C, 0x10B), (0x8664, 0x20B), (0xAA64, 0x20B)):
            exe = self.write("a.exe", make_pe(machine=machine, magic=magic))
            out = self.path("b.exe")
            run = Run("patch", exe, out, "--password-stdin", stdin=DUMMY)
            self.assertEqual(run.code, 0, run.err)
            self.assertEqual(Run("verify", out, "--password-stdin", stdin=DUMMY).code, 0)
            self.assertEqual(tool.analyse(self.read("b.exe"))["pe"]["machine"],
                             {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}[machine])

    def test_signed_image_is_refused(self):
        exe = self.write("a.exe", make_pe(signed=True))
        run = Run("patch", exe, self.path("b.exe"), "--password-stdin", stdin=DUMMY)
        self.assertEqual(run.code, 2)
        self.assertIn("signature", run.err)
        self.assertFalse(os.path.exists(self.path("b.exe")))

    def test_not_a_pe_is_refused(self):
        data = bytearray(0x1000)
        data[0x400:0x400 + 18] = tool.MARKER
        data[0x400 + 18] = 1
        exe = self.write("a.bin", bytes(data))
        self.assertEqual(Run("patch", exe, self.path("b.bin"), "--password-stdin", stdin=DUMMY).code, 2)

    def test_patched_image_is_not_patched_twice(self):
        exe = self.write("a.exe", make_pe())
        out = self.path("b.exe")
        self.assertEqual(Run("patch", exe, out, "--password-stdin", stdin=DUMMY).code, 0)

        again = Run("patch", out, self.path("c.exe"), "--password-stdin", stdin=b"another-password")
        self.assertEqual(again.code, 2)
        self.assertFalse(os.path.exists(self.path("c.exe")))

        forced = Run("patch", out, self.path("c.exe"), "--password-stdin", "--force", stdin=b"another-password")
        self.assertEqual(forced.code, 0, forced.err)
        self.assertEqual(Run("verify", self.path("c.exe"), "--password-stdin", stdin=b"another-password").code, 0)

    def test_password_rules(self):
        exe = self.write("a.exe", make_pe())
        out = self.path("b.exe")

        for bad in (b"", b"\n", b"x" * 97, b"a\x01b", b"a\x7fb", b"\xc0\xaf", b"abc\xd0",
                    b"\xed\xa0\x80", b"a\xc2\x85", b"ok " + tool.MARKER):
            run = Run("patch", exe, out, "--password-stdin", stdin=bad)
            self.assertEqual(run.code, 2, repr(bad))
            self.assertFalse(os.path.exists(out), repr(bad))

        for good in (b"x", b"x" * 96, "Пароль-42".encode("utf-8")):
            run = Run("patch", exe, out, "--password-stdin", stdin=good)
            self.assertEqual(run.code, 0, run.err)
            self.assertEqual(Run("verify", out, "--password-stdin", stdin=good).code, 0)
            os.unlink(out)

    def test_verify_tells_a_wrong_password(self):
        exe = self.write("a.exe", make_pe())
        out = self.path("b.exe")
        self.assertEqual(Run("patch", exe, out, "--password-stdin", stdin=DUMMY).code, 0)

        wrong = Run("verify", out, "--password-stdin", stdin=b"something-else")
        self.assertEqual(wrong.code, 3)
        self.assertNotIn(DUMMY.decode(), wrong.out + wrong.err)

    def test_verify_of_an_unpatched_image_fails(self):
        exe = self.write("a.exe", make_pe())
        self.assertEqual(Run("verify", exe, "--password-stdin", stdin=DUMMY).code, 2)

    def test_damaged_slot_is_refused(self):
        data = bytearray(make_pe())
        data[0x400 + 30] = 0x41      # something in the password of an empty slot
        exe = self.write("a.exe", bytes(data))
        self.assertEqual(Run("scan", exe).code, 2)
        self.assertEqual(Run("patch", exe, self.path("b.exe"), "--password-stdin", stdin=DUMMY).code, 2)

    def test_password_file(self):
        exe = self.write("a.exe", make_pe())
        pw = self.write("pw.txt", DUMMY + b"\n")
        out = self.path("b.exe")
        self.assertEqual(Run("patch", exe, out, "--password-file", pw).code, 0)
        self.assertEqual(Run("verify", out, "--password-file", pw).code, 0)


if __name__ == "__main__":
    unittest.main()
