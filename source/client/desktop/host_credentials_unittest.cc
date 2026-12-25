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

#include "client/desktop/host_credentials.h"

#include <gtest/gtest.h>

#include <array>
#include <string>

#include "base/peer/host_id.h"
#include "client/storage/secret_slot.h"

namespace {

using host_credentials::Source;
using host_credentials::StoredCredentials;
using host_credentials::StoredState;
using Stored = StoredCredentials;

// Not a password of anything: the tests never use the real one, and the password never gets into
// a message of a test (the checks compare the values and print nothing of them).
const char kDummy[] = "TEST-ONLY-not-a-real-password-0123";
const char kOther[] = "TEST-ONLY-other-value-4567";

//--------------------------------------------------------------------------------------------------
// The password of a slot that is filled by the same code as the tool of the build uses.
SecureString slotPassword(const std::string& password)
{
    std::array<uint8_t, secret_slot::kSlotSize> slot;
    EXPECT_TRUE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(password.data()), password.size()));

    secret_slot::Status status = secret_slot::Status::UNPATCHED;
    SecureString result = secret_slot::passwordFrom(slot.data(), slot.size(), &status);
    EXPECT_EQ(status, secret_slot::Status::VALID);
    return result;
}

//--------------------------------------------------------------------------------------------------
// The password of a slot that is empty, so the default has nothing to give.
SecureString emptySlotPassword()
{
    std::array<uint8_t, secret_slot::kSlotSize> slot;
    secret_slot::makeEmpty(slot.data());
    return secret_slot::passwordFrom(slot.data(), slot.size());
}

//--------------------------------------------------------------------------------------------------
// The password of a slot whose checksum is broken: it is not taken for a password.
SecureString damagedSlotPassword()
{
    std::array<uint8_t, secret_slot::kSlotSize> slot;
    EXPECT_TRUE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(kDummy), sizeof(kDummy) - 1));
    slot[secret_slot::kPayloadOffset] ^= 0x01;
    return secret_slot::passwordFrom(slot.data(), slot.size());
}

//--------------------------------------------------------------------------------------------------
HostConfig addressHost(const QString& address = "192.168.0.10")
{
    HostConfig host;
    host.setAddress(address);
    return host;
}

//--------------------------------------------------------------------------------------------------
HostConfig idHost(HostId host_id = 100500)
{
    return HostConfig::forRouterHost(host_id, "name");
}

//--------------------------------------------------------------------------------------------------
Stored savedPair(const QString& user, const char* password)
{
    Stored stored;
    stored.state = StoredState::FOUND;
    stored.username = user;
    stored.password = SecureString(QString::fromLatin1(password));
    return stored;
}

// The record of the host is there but it does not read.
Stored unreadableRecord()
{
    Stored stored;
    stored.state = StoredState::UNREADABLE;
    return stored;
}

//--------------------------------------------------------------------------------------------------
QString defaultUser()
{
    return QString::fromUtf16(host_credentials::kDefaultUserName);
}

} // namespace

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, HostWithNothingGetsTheDefaultByAddress)
{
    HostConfig host = addressHost();
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), password), Source::DEFAULT);
    EXPECT_EQ(host.username(), defaultUser());
    EXPECT_EQ(host.username(), QString("sprt"));
    EXPECT_TRUE(host.password() == password);
    EXPECT_FALSE(host.hasExplicitCredentials());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, HostWithNothingGetsTheDefaultByPermanentId)
{
    HostConfig host = idHost();
    ASSERT_TRUE(host.hasPermanentId());
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), password), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
    EXPECT_TRUE(host.password() == password);
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, SavedPairWithNothingInItIsNoCredentials)
{
    // A host of the address book that keeps no credentials answers with an empty pair.
    HostConfig host = addressHost();
    host.setEntryId(7);
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair(QString(), ""), password), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
    EXPECT_TRUE(host.password() == password);
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, SavedCredentialsWinOverTheDefault)
{
    HostConfig host = addressHost();
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", kOther), password), Source::STORED);
    EXPECT_EQ(host.username(), QString("operator"));
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
    EXPECT_FALSE(host.password() == password);
}

//--------------------------------------------------------------------------------------------------
// A saved record with only a user name is not a choice of the user: the default replaces it.
TEST(HostCredentialsTest, SavedUserNameWithoutPasswordIsReplacedByTheDefault)
{
    HostConfig host = addressHost();
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", ""), password), Source::DEFAULT);
    EXPECT_EQ(host.username(), defaultUser());
    EXPECT_TRUE(host.password() == password);
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, SavedPasswordWithoutUserNameIsReplacedByTheDefault)
{
    HostConfig host = addressHost();
    const SecureString password = slotPassword(kDummy);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair(QString(), kOther), password), Source::DEFAULT);
    EXPECT_EQ(host.username(), defaultUser());
    EXPECT_TRUE(host.password() == password);
    EXPECT_FALSE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, IncompleteSavedRecordOfAPermanentIdGetsTheDefault)
{
    HostConfig host = idHost();
    ASSERT_TRUE(host.hasPermanentId());

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", ""), slotPassword(kDummy)),
              Source::DEFAULT);
    EXPECT_EQ(host.username(), defaultUser());
}

//--------------------------------------------------------------------------------------------------
// The default replaces an incomplete record only when it can be used: with an empty or a damaged
// slot the part that is saved goes to the dialog.
TEST(HostCredentialsTest, IncompleteSavedRecordWithoutAUsableSlotGoesToTheDialog)
{
    for (const SecureString& slot : { emptySlotPassword(), damagedSlotPassword() })
    {
        HostConfig named = addressHost();
        EXPECT_EQ(host_credentials::resolve(&named, savedPair("operator", ""), slot), Source::DIALOG);
        EXPECT_EQ(named.username(), QString("operator"));
        EXPECT_TRUE(named.password().isEmpty());

        HostConfig keyed = addressHost();
        EXPECT_EQ(host_credentials::resolve(&keyed, savedPair(QString(), kOther), slot), Source::DIALOG);
        EXPECT_TRUE(keyed.username().isEmpty());
        EXPECT_TRUE(keyed.password() == SecureString(QString::fromLatin1(kOther)));
    }
}

//--------------------------------------------------------------------------------------------------
// A host that does not take the default (portable, temporary ID, no address) keeps the dialog
// with the saved part filled in.
TEST(HostCredentialsTest, IncompleteSavedRecordOfAHostWithoutDefaultGoesToTheDialog)
{
    HostConfig portable = addressHost();
    portable.setPortable(true);
    ASSERT_FALSE(host_credentials::isDefaultAllowed(portable));
    EXPECT_EQ(host_credentials::resolve(&portable, savedPair("operator", ""), slotPassword(kDummy)),
              Source::DIALOG);
    EXPECT_EQ(portable.username(), QString("operator"));
    EXPECT_TRUE(portable.password().isEmpty());

    HostConfig temporary = idHost(kMinTempHostId);
    ASSERT_FALSE(host_credentials::isDefaultAllowed(temporary));
    EXPECT_EQ(host_credentials::resolve(&temporary, savedPair(QString(), kOther), slotPassword(kDummy)),
              Source::DIALOG);
    EXPECT_TRUE(temporary.username().isEmpty());
    EXPECT_TRUE(temporary.password() == SecureString(QString::fromLatin1(kOther)));

    HostConfig no_address;
    EXPECT_EQ(host_credentials::resolve(&no_address, savedPair("operator", ""), slotPassword(kDummy)),
              Source::DIALOG);
}

//--------------------------------------------------------------------------------------------------
// The command line is the user's own choice: an incomplete record does not take it away.
TEST(HostCredentialsTest, IncompleteSavedRecordDoesNotOverrideTheCommandLine)
{
    HostConfig host = addressHost();
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString::fromLatin1(kOther)));
    host.setExplicitCredentials(true);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", ""), slotPassword(kDummy)),
              Source::EXPLICIT);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, CommandLineWinsOverSavedAndDefault)
{
    HostConfig host = addressHost();
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString::fromLatin1(kOther)));
    host.setExplicitCredentials(true);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", "saved-value"), slotPassword(kDummy)),
              Source::EXPLICIT);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, CommandLineUserNameAloneIsNotCompletedBySavedOrDefault)
{
    HostConfig host = addressHost();
    host.setUsername("cli-user");
    host.setExplicitCredentials(true);

    EXPECT_EQ(host_credentials::resolve(&host, savedPair("operator", kOther), slotPassword(kDummy)),
              Source::DIALOG);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password().isEmpty());

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), slotPassword(kDummy)), Source::DIALOG);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, CommandLinePasswordAloneIsNotGivenTheDefaultUser)
{
    HostConfig host = addressHost();
    host.setPassword(SecureString(QString::fromLatin1(kOther)));
    host.setExplicitCredentials(true);

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), slotPassword(kDummy)), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, EmptySlotLeavesTheDialog)
{
    HostConfig host = addressHost();

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), emptySlotPassword()), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, DamagedSlotLeavesTheDialog)
{
    HostConfig host = addressHost();
    const SecureString password = damagedSlotPassword();
    EXPECT_TRUE(password.isEmpty());

    EXPECT_EQ(host_credentials::resolve(&host, Stored(), password), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, PortableHostKeepsTheDialog)
{
    HostConfig host = idHost();
    host.setPortable(true);

    EXPECT_FALSE(host_credentials::isDefaultAllowed(host));
    EXPECT_EQ(host_credentials::resolve(&host, Stored(), slotPassword(kDummy)), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, TemporaryIdKeepsTheDialog)
{
    HostConfig host = idHost(kMinTempHostId);
    ASSERT_FALSE(host.hasPermanentId());

    EXPECT_FALSE(host_credentials::isDefaultAllowed(host));
    EXPECT_EQ(host_credentials::resolve(&host, Stored(), slotPassword(kDummy)), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, HostWithoutAddressKeepsTheDialog)
{
    HostConfig host;

    EXPECT_FALSE(host_credentials::isDefaultAllowed(host));
    EXPECT_EQ(host_credentials::resolve(&host, Stored(), slotPassword(kDummy)), Source::DIALOG);
}

//--------------------------------------------------------------------------------------------------
// What is filled in a host is a plain value of the connection: resolving the host again keeps it,
// and a password the user typed after a refusal is not replaced by the default.
TEST(HostCredentialsTest, SecondResolveOfAFilledHostKeepsTheValues)
{
    HostConfig host = addressHost();
    const SecureString password = slotPassword(kDummy);

    ASSERT_EQ(host_credentials::resolve(&host, Stored(), password), Source::DEFAULT);
    EXPECT_EQ(host_credentials::resolve(&host, Stored(), password), Source::STORED);
    EXPECT_EQ(host.username(), QString("sprt"));

    // The user typed another password after the refusal: the default does not come back over it.
    host.setPassword(SecureString(QString::fromLatin1(kOther)));
    EXPECT_EQ(host_credentials::resolve(&host, Stored(), password), Source::STORED);
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
// A record that could not be read is not an empty one: the default is not put over it, the user
// is asked. This is the case that used to fall back to the default of the company.
TEST(HostCredentialsTest, UnreadableRecordOfAnAddressHostLeavesTheDialogWithoutTheDefault)
{
    HostConfig host = addressHost();
    host.setEntryId(7);

    EXPECT_EQ(host_credentials::resolve(&host, unreadableRecord(), slotPassword(kDummy)),
              Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST(HostCredentialsTest, UnreadableRecordOfAPermanentIdLeavesTheDialogWithoutTheDefault)
{
    HostConfig host = idHost();
    ASSERT_TRUE(host.hasPermanentId());

    EXPECT_EQ(host_credentials::resolve(&host, unreadableRecord(), slotPassword(kDummy)),
              Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The command line is the user's own choice: an unreadable record does not take it away.
TEST(HostCredentialsTest, UnreadableRecordKeepsTheCommandLineCredentials)
{
    HostConfig host = addressHost();
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString::fromLatin1(kOther)));
    host.setExplicitCredentials(true);

    EXPECT_EQ(host_credentials::resolve(&host, unreadableRecord(), slotPassword(kDummy)),
              Source::EXPLICIT);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password() == SecureString(QString::fromLatin1(kOther)));
}

//--------------------------------------------------------------------------------------------------
// No record at all is still no credentials: the default may be used, as before.
TEST(HostCredentialsTest, MissingRecordStillGetsTheDefault)
{
    HostConfig host = addressHost();
    host.setEntryId(7);

    const Stored none;
    ASSERT_EQ(none.state, StoredState::NONE);
    EXPECT_EQ(host_credentials::resolve(&host, none, slotPassword(kDummy)), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
}
