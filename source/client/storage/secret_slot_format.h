//
// Aspia Project
// Copyright (C) 2016-2026 Dmitry Chapyshev <dmitry@aspia.ru>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

#ifndef CLIENT_STORAGE_SECRET_SLOT_FORMAT_H
#define CLIENT_STORAGE_SECRET_SLOT_FORMAT_H

#include <cstddef>
#include <cstdint>

// The binary format of the secret slot (version 1). The slot is a fixed block of kSlotSize bytes in
// the image of the client. A program that patches the file finds it by the marker, writes the
// password into it and does nothing else. The full description, with the way to check and the limits
// of the signature, is in source/client/storage/SECRET_SLOT.md.
//
// This file does not depend on Qt, so that the format can be tested and read by any tool.
//
//   offset  size  field
//        0    18  marker, the ASCII text "ASPIA_SECRET_SLOT_" (it is the only place of the image
//                 where the text is written in full)
//       18     1  version of the format, 0x01
//       19     1  state: 0x00 - empty (not patched), 0x01 - filled
//       20     2  length of the password in bytes, little endian (0 when empty)
//       22     2  reserved, zero
//       24    96  password in UTF-8, the rest is filled with zeros
//      120     4  CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320, initial and final xor
//                 0xFFFFFFFF) of the bytes 18..119, little endian; zero when empty
//      124     4  reserved, zero
namespace secret_slot {

constexpr size_t kMarkerSize = 18;
constexpr size_t kSlotSize = 128;

constexpr size_t kVersionOffset = 18;
constexpr size_t kStateOffset = 19;
constexpr size_t kLengthOffset = 20;
constexpr size_t kReservedOffset = 22;
constexpr size_t kPayloadOffset = 24;
constexpr size_t kPayloadSize = 96;
constexpr size_t kChecksumOffset = 120;
constexpr size_t kTailOffset = 124;

// The part of the slot that the checksum covers: from the version to the end of the password.
constexpr size_t kCheckedOffset = kVersionOffset;
constexpr size_t kCheckedSize = kChecksumOffset - kVersionOffset;

constexpr uint8_t kVersion = 1;
constexpr uint8_t kStateEmpty = 0;
constexpr uint8_t kStateFilled = 1;

enum class Status
{
    // Made by the build and not patched: the only state in which there is no password. There is
    // nothing to connect with, and nothing is taken from the slot.
    UNPATCHED,

    // The slot holds a valid password: offset and size are set.
    VALID,

    // Anything else: damaged, patched by a wrong tool, not a slot at all. The slot is not used.
    MALFORMED
};

struct Parsed
{
    Status status = Status::MALFORMED;

    // Where the password is in the slot and how long it is. Set only when the status is VALID.
    size_t password_offset = 0;
    size_t password_size = 0;
};

uint32_t crc32(const uint8_t* data, size_t size);

// Whether |size| bytes at |data| start with the marker. The marker is assembled from two parts
// that are not next to each other in the image, so the text exists only in the slot itself.
bool hasMarker(const uint8_t* data, size_t size);

// Reads the slot of exactly kSlotSize bytes. A slot of another size, of another version or with a
// deviation from the format of any kind is MALFORMED; an unpatched slot is never VALID.
Parsed parse(const uint8_t* slot, size_t size);

// Writes the empty slot (as the build leaves it).
void makeEmpty(uint8_t* slot);

// Writes the slot with |password| of |size| bytes. Returns false and leaves the slot empty when the
// password does not fit the rules of parse(): the length is 1..kPayloadSize, valid UTF-8, no control
// characters, not the text of the marker. Meant for the tests and for the tool that patches.
bool makeFilled(uint8_t* slot, const uint8_t* password, size_t size);

} // namespace secret_slot

#endif // CLIENT_STORAGE_SECRET_SLOT_FORMAT_H
