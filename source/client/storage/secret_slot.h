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

#ifndef CLIENT_STORAGE_SECRET_SLOT_H
#define CLIENT_STORAGE_SECRET_SLOT_H

#include <cstddef>
#include <cstdint>

#include "base/crypto/secure_string.h"
#include "client/storage/secret_slot_format.h"

// The password of the router of the company that a tool writes into the image of the client after the
// build (see SECRET_SLOT.md). The build puts no password there: the slot is empty, and an empty or a
// damaged slot gives no password at all, the first start leaves the router for the user to fill in.
namespace secret_slot {

// Exit codes of "aspia_client --check-secret-slot". The password is never printed or returned.
constexpr int kExitFilled = 0;
constexpr int kExitUnpatched = 10;
constexpr int kExitMalformed = 11;

// The state of the slot of this image.
Status embeddedStatus();

// The password of the slot of this image. Empty unless the slot is VALID: the text of an empty or a
// damaged slot is never taken for a password. The buffers that held the copy of the slot are cleaned.
SecureString embeddedPassword();

// The same for the slot given in |slot| of |size| bytes (for the tests).
SecureString passwordFrom(const uint8_t* slot, size_t size, Status* status = nullptr);

// The exit code of the check of the embedded slot.
int checkExitCode();

} // namespace secret_slot

#endif // CLIENT_STORAGE_SECRET_SLOT_H
