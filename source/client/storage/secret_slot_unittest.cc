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

#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <string>

namespace {

using Slot = std::array<uint8_t, secret_slot::kSlotSize>;

// Not a password of anything: the tests never use the real one.
const char kDummy[] = "TEST-ONLY-not-a-real-password-0123";

//--------------------------------------------------------------------------------------------------
Slot emptySlot()
{
    Slot slot;
    secret_slot::makeEmpty(slot.data());
    return slot;
}

//--------------------------------------------------------------------------------------------------
Slot filledSlot(const std::string& password)
{
    Slot slot;
    EXPECT_TRUE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(password.data()), password.size()));
    return slot;
}

//--------------------------------------------------------------------------------------------------
secret_slot::Status statusOf(const Slot& slot)
{
    return secret_slot::parse(slot.data(), slot.size()).status;
}

//--------------------------------------------------------------------------------------------------
// Puts a correct checksum into the slot, so that a test breaks one rule only.
void fixChecksum(Slot* slot)
{
    const uint32_t crc = secret_slot::crc32(slot->data() + secret_slot::kCheckedOffset,
                                            secret_slot::kCheckedSize);
    for (size_t i = 0; i < 4; ++i)
        (*slot)[secret_slot::kChecksumOffset + i] = static_cast<uint8_t>((crc >> (8 * i)) & 0xFF);
}

} // namespace

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, Crc32MatchesTheStandardVector)
{
    EXPECT_EQ(secret_slot::crc32(reinterpret_cast<const uint8_t*>("123456789"), 9), 0xCBF43926u);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, LayoutIsTheDocumentedOne)
{
    EXPECT_EQ(secret_slot::kSlotSize, 128u);
    EXPECT_EQ(secret_slot::kMarkerSize, 18u);
    EXPECT_EQ(secret_slot::kPayloadOffset + secret_slot::kPayloadSize, secret_slot::kChecksumOffset);
    EXPECT_EQ(secret_slot::kChecksumOffset + 4, secret_slot::kTailOffset);
    EXPECT_EQ(secret_slot::kTailOffset + 4, secret_slot::kSlotSize);

    const Slot slot = emptySlot();
    EXPECT_EQ(std::memcmp(slot.data(), "ASPIA_SECRET_SLOT_", 18), 0);
    EXPECT_TRUE(secret_slot::hasMarker(slot.data(), slot.size()));
    EXPECT_EQ(slot[18], 1);
    EXPECT_EQ(slot[19], 0);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, EmptySlotGivesNoPassword)
{
    const Slot slot = emptySlot();
    EXPECT_EQ(statusOf(slot), secret_slot::Status::UNPATCHED);

    secret_slot::Status status = secret_slot::Status::VALID;
    EXPECT_TRUE(secret_slot::passwordFrom(slot.data(), slot.size(), &status).isEmpty());
    EXPECT_EQ(status, secret_slot::Status::UNPATCHED);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, SlotOfZerosIsNotASlot)
{
    Slot slot;
    slot.fill(0);
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);
    EXPECT_TRUE(secret_slot::passwordFrom(slot.data(), slot.size()).isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, FilledSlotGivesThePassword)
{
    const Slot slot = filledSlot(kDummy);

    secret_slot::Status status = secret_slot::Status::UNPATCHED;
    const SecureString password = secret_slot::passwordFrom(slot.data(), slot.size(), &status);

    EXPECT_EQ(status, secret_slot::Status::VALID);
    EXPECT_EQ(password, SecureString(QString::fromLatin1(kDummy)));
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, LongestPasswordFits)
{
    const std::string text(secret_slot::kPayloadSize, 'x');
    const Slot slot = filledSlot(text);

    const secret_slot::Parsed parsed = secret_slot::parse(slot.data(), slot.size());
    EXPECT_EQ(parsed.status, secret_slot::Status::VALID);
    EXPECT_EQ(parsed.password_size, secret_slot::kPayloadSize);
    EXPECT_EQ(secret_slot::passwordFrom(slot.data(), slot.size()).size(),
              static_cast<qsizetype>(secret_slot::kPayloadSize));
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, TooLongPasswordIsRefusedByTheWriter)
{
    const std::string text(secret_slot::kPayloadSize + 1, 'x');

    Slot slot;
    EXPECT_FALSE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(text.data()), text.size()));

    // What the writer refuses leaves the slot empty, not half written.
    EXPECT_EQ(statusOf(slot), secret_slot::Status::UNPATCHED);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, TooLongLengthInTheSlotIsRefusedByTheReader)
{
    Slot slot = filledSlot(kDummy);

    // The length claims more than the field holds, whatever the checksum says.
    slot[secret_slot::kLengthOffset] = static_cast<uint8_t>(secret_slot::kPayloadSize + 1);
    fixChecksum(&slot);
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);

    slot[secret_slot::kLengthOffset] = 0xFF;
    slot[secret_slot::kLengthOffset + 1] = 0xFF;
    fixChecksum(&slot);
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);
    EXPECT_TRUE(secret_slot::passwordFrom(slot.data(), slot.size()).isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, FilledSlotWithoutLengthIsRefused)
{
    Slot slot = filledSlot(kDummy);

    std::memset(slot.data() + secret_slot::kPayloadOffset, 0, secret_slot::kPayloadSize);
    slot[secret_slot::kLengthOffset] = 0;
    slot[secret_slot::kLengthOffset + 1] = 0;
    fixChecksum(&slot);

    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, EmptyPasswordIsRefusedByTheWriter)
{
    Slot slot;
    EXPECT_FALSE(secret_slot::makeFilled(slot.data(), reinterpret_cast<const uint8_t*>(""), 0));
    EXPECT_FALSE(secret_slot::makeFilled(slot.data(), nullptr, 5));
    EXPECT_EQ(statusOf(slot), secret_slot::Status::UNPATCHED);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, EveryChangedBitInAFilledSlotIsRefused)
{
    const Slot good = filledSlot(kDummy);

    for (size_t byte = 0; byte < good.size(); ++byte)
    {
        for (int bit = 0; bit < 8; ++bit)
        {
            Slot slot = good;
            slot[byte] ^= static_cast<uint8_t>(1 << bit);

            EXPECT_NE(statusOf(slot), secret_slot::Status::VALID)
                << "byte " << byte << ", bit " << bit;
        }
    }
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, TraceInAnEmptySlotIsNotAnEmptySlot)
{
    // The build leaves the slot empty. A password written without the state, a length without a
    // password, a checksum without anything: none of that is the empty slot, none gives a password.
    for (size_t offset : { secret_slot::kLengthOffset, secret_slot::kReservedOffset,
                           secret_slot::kPayloadOffset, secret_slot::kPayloadOffset + 40,
                           secret_slot::kChecksumOffset, secret_slot::kTailOffset })
    {
        Slot slot = emptySlot();
        slot[offset] = 0x41;

        EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED) << "offset " << offset;
        EXPECT_TRUE(secret_slot::passwordFrom(slot.data(), slot.size()).isEmpty());
    }
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, UnknownVersionAndStateAreRefused)
{
    Slot slot = filledSlot(kDummy);
    slot[secret_slot::kVersionOffset] = 2;
    fixChecksum(&slot);
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);

    slot = filledSlot(kDummy);
    slot[secret_slot::kStateOffset] = 2;
    fixChecksum(&slot);
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, WrongSizeAndWrongMarkerAreRefused)
{
    const Slot good = filledSlot(kDummy);
    EXPECT_EQ(secret_slot::parse(good.data(), good.size() - 1).status, secret_slot::Status::MALFORMED);
    EXPECT_EQ(secret_slot::parse(good.data(), good.size() + 1).status, secret_slot::Status::MALFORMED);
    EXPECT_EQ(secret_slot::parse(nullptr, good.size()).status, secret_slot::Status::MALFORMED);

    Slot slot = good;
    slot[0] = 'a';
    EXPECT_EQ(statusOf(slot), secret_slot::Status::MALFORMED);
    EXPECT_FALSE(secret_slot::hasMarker(slot.data(), slot.size()));
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, PasswordMustBeText)
{
    Slot slot;

    auto refuses = [&slot](const std::string& password)
    {
        return !secret_slot::makeFilled(
            slot.data(), reinterpret_cast<const uint8_t*>(password.data()), password.size());
    };

    EXPECT_TRUE(refuses(std::string("a\x01" "b")));            // control character
    EXPECT_TRUE(refuses(std::string("a\0b", 3)));              // zero inside
    EXPECT_TRUE(refuses(std::string("a\x7F")));                // DEL
    EXPECT_TRUE(refuses(std::string("a\xC2\x85")));            // C1 control, U+0085
    EXPECT_TRUE(refuses(std::string("\xC0\xAF")));             // overlong
    EXPECT_TRUE(refuses(std::string("abc\xD0")));              // cut in the middle
    EXPECT_TRUE(refuses(std::string("\xED\xA0\x80")));         // surrogate
    EXPECT_TRUE(refuses(std::string("\xF4\x90\x80\x80")));     // above U+10FFFF
    EXPECT_TRUE(refuses(std::string("\xFF")));                 // not UTF-8 at all

    // A real text, Cyrillic included, is accepted and comes back unchanged.
    const std::string text = "\xD0\x9F\xD0\xB0\xD1\x80\xD0\xBE\xD0\xBB\xD1\x8C-42";
    slot = filledSlot(text);
    EXPECT_EQ(secret_slot::passwordFrom(slot.data(), slot.size()),
              SecureString(QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()))));
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, TextOfTheMarkerIsNotAPassword)
{
    // The empty slot must not be turned into a password by copying the slot into itself.
    Slot slot;
    const std::string text = std::string("x") + std::string(reinterpret_cast<const char*>(emptySlot().data()), 18);
    EXPECT_FALSE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

//--------------------------------------------------------------------------------------------------
TEST(SecretSlotTest, ImageOfTheTestsIsBuiltWithAnEmptySlot)
{
    // The build puts no password into the image. The tests run with the slot as the build left it.
    EXPECT_EQ(secret_slot::embeddedStatus(), secret_slot::Status::UNPATCHED);
    EXPECT_TRUE(secret_slot::embeddedPassword().isEmpty());
    EXPECT_EQ(secret_slot::checkExitCode(), secret_slot::kExitUnpatched);
}
