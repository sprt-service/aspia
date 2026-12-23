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

#include "client/storage/secret_slot.h"

#include <array>

#include "base/crypto/secure_byte_array.h"
#include "base/crypto/secure_memory.h"

// The slot of this image: the only copy of the marker, written byte by byte so that no other string
// of the program has it. It is volatile, so the compiler can not see what it holds and has to read it
// at the run time: the tool that patches the file changes it after the compilation. The block has a
// name of the C linkage, so that it is kept as it is and found by the marker only.
extern "C" alignas(16) const volatile uint8_t aspia_secret_slot_v1[secret_slot::kSlotSize] =
{
    // The marker.
    'A', 'S', 'P', 'I', 'A', '_', 'S', 'E', 'C', 'R', 'E', 'T', '_', 'S', 'L', 'O', 'T', '_',

    // The version, the state "empty", the length, the reserved bytes.
    secret_slot::kVersion, secret_slot::kStateEmpty, 0, 0, 0, 0,

    // The rest is zeros: the password (96 bytes), the checksum, the reserved bytes.
};

namespace secret_slot {

namespace {

//--------------------------------------------------------------------------------------------------
// A copy of the slot of this image: read byte by byte through the volatile access.
std::array<uint8_t, kSlotSize> copyEmbedded()
{
    std::array<uint8_t, kSlotSize> copy;
    for (size_t i = 0; i < kSlotSize; ++i)
        copy[i] = aspia_secret_slot_v1[i];

    return copy;
}

} // namespace

//--------------------------------------------------------------------------------------------------
Status embeddedStatus()
{
    std::array<uint8_t, kSlotSize> copy = copyEmbedded();
    const Status status = parse(copy.data(), copy.size()).status;
    memZero(copy.data(), copy.size());
    return status;
}

//--------------------------------------------------------------------------------------------------
SecureString passwordFrom(const uint8_t* slot, size_t size, Status* status)
{
    const Parsed parsed = parse(slot, size);
    if (status)
        *status = parsed.status;

    if (parsed.status != Status::VALID)
        return SecureString();

    // The bytes go straight into a secure container; only the password of the slot is copied.
    return SecureString::fromUtf8(SecureByteArray(
        reinterpret_cast<const char*>(slot + parsed.password_offset),
        static_cast<qsizetype>(parsed.password_size)));
}

//--------------------------------------------------------------------------------------------------
SecureString embeddedPassword()
{
    std::array<uint8_t, kSlotSize> copy = copyEmbedded();
    SecureString password = passwordFrom(copy.data(), copy.size());
    memZero(copy.data(), copy.size());
    return password;
}

//--------------------------------------------------------------------------------------------------
int checkExitCode()
{
    switch (embeddedStatus())
    {
        case Status::VALID:
            return kExitFilled;

        case Status::UNPATCHED:
            return kExitUnpatched;

        default:
            return kExitMalformed;
    }
}

} // namespace secret_slot
