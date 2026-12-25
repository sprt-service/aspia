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

#include "client/storage/database_test_base.h"
#include "client/storage/secret_slot.h"

// The path of ClientWindow::connectToHost without the window: the same call, the real address
// book of a test database and the password of a slot filled by the code of the build tool. The
// dialog is asked for exactly when the answer is Source::DIALOG, so every other answer is a
// connection that starts without it.
class HostCredentialsPathTest : public DatabaseTestBase
{
protected:
    using Source = host_credentials::Source;

    static SecureString slotPassword()
    {
        // Not a password of anything: the tests never use the real one.
        const std::string password = "TEST-ONLY-not-a-real-password-0123";

        std::array<uint8_t, secret_slot::kSlotSize> slot;
        EXPECT_TRUE(secret_slot::makeFilled(
            slot.data(), reinterpret_cast<const uint8_t*>(password.data()), password.size()));
        return secret_slot::passwordFrom(slot.data(), slot.size());
    }

    // The host of the address book as the connection of the window gets it.
    HostConfig localHost(const QString& address, qint64 credential_id = 0)
    {
        LocalHostConfig host;
        host.setName("office");
        host.setAddress(address);
        host.setCredentialId(credential_id);
        EXPECT_TRUE(local_hosts_.add(host));

        LocalHostConfig found;
        EXPECT_EQ(local_hosts_.find(host.id(), &found), Database::FindResult::FOUND);
        return HostConfig::forLocalHost(found);
    }

    Source apply(HostConfig* host, const SecureString& slot_password)
    {
        return host_credentials::apply(host, slot_password, db_);
    }
};

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, LocalHostWithoutCredentialsGetsTheDefaultWithoutTheDialog)
{
    HostConfig host = localHost("192.168.0.10");
    ASSERT_GT(host.entryId(), 0);

    const SecureString password = slotPassword();
    EXPECT_EQ(apply(&host, password), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
    EXPECT_TRUE(host.password() == password);

    // Nothing is saved to the address book by the default.
    const host_credentials::StoredCredentials after = host_credentials::stored(host, db_);
    EXPECT_EQ(after.state, host_credentials::StoredState::FOUND);
    EXPECT_TRUE(after.username.isEmpty());
    EXPECT_TRUE(after.password.isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, LocalHostWithItsOwnCredentialsKeepsThem)
{
    const qint64 credential_id = addCredential("operator", "operator", "TEST-ONLY-saved-value");
    HostConfig host = localHost("192.168.0.10", credential_id);

    EXPECT_EQ(apply(&host, slotPassword()), Source::STORED);
    EXPECT_EQ(host.username(), QString("operator"));
    EXPECT_TRUE(host.password() == SecureString(QString("TEST-ONLY-saved-value")));
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, RouterHostByIdWithoutARecordGetsTheDefault)
{
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    ASSERT_FALSE(host.hasExplicitCredentials());

    const SecureString password = slotPassword();
    EXPECT_EQ(apply(&host, password), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
    EXPECT_TRUE(host.password() == password);
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, RouterHostByIdWithARecordWithoutCredentialsGetsTheDefault)
{
    addRouterHost(100500, "", "");
    HostConfig host = HostConfig::forRouterHost(100500, "name");

    EXPECT_EQ(apply(&host, slotPassword()), Source::DEFAULT);
    EXPECT_EQ(host.username(), QString("sprt"));
}

//--------------------------------------------------------------------------------------------------
// A record of the book with only a user name or only a password counts as missing for the default.
TEST_F(HostCredentialsPathTest, RouterHostByIdWithAnIncompleteRecordGetsTheDefault)
{
    const SecureString password = slotPassword();

    addIncompleteRouterHost(100500, "operator", "");
    HostConfig named = HostConfig::forRouterHost(100500, "name");
    EXPECT_EQ(apply(&named, password), Source::DEFAULT);
    EXPECT_EQ(named.username(), QString("sprt"));
    EXPECT_TRUE(named.password() == password);

    addIncompleteRouterHost(100501, "", "TEST-ONLY-saved-value");
    HostConfig keyed = HostConfig::forRouterHost(100501, "name");
    EXPECT_EQ(apply(&keyed, password), Source::DEFAULT);
    EXPECT_EQ(keyed.username(), QString("sprt"));
    EXPECT_TRUE(keyed.password() == password);
}

//--------------------------------------------------------------------------------------------------
// The command line wins over an incomplete record, and a partial command line is not completed.
TEST_F(HostCredentialsPathTest, IncompleteRecordDoesNotOverrideTheCommandLine)
{
    addIncompleteRouterHost(100500, "operator", "");

    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString("TEST-ONLY-cli-value")));
    host.setExplicitCredentials(true);
    EXPECT_EQ(apply(&host, slotPassword()), Source::EXPLICIT);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password() == SecureString(QString("TEST-ONLY-cli-value")));

    HostConfig partial = HostConfig::forRouterHost(100500, "name");
    partial.setUsername("cli-user");
    partial.setExplicitCredentials(true);
    EXPECT_EQ(apply(&partial, slotPassword()), Source::DIALOG);
    EXPECT_EQ(partial.username(), QString("cli-user"));
    EXPECT_TRUE(partial.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// An incomplete record is not a saved user name: when the default is refused, the user is asked.
TEST_F(HostCredentialsPathTest, RefusalOfTheDefaultOverAnIncompleteRecordAsks)
{
    addIncompleteRouterHost(100500, "operator", "");
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    ASSERT_EQ(apply(&host, slotPassword()), Source::DEFAULT);

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, RouterHostByIdWithSavedCredentialsKeepsThem)
{
    addRouterHost(100500, "operator", "TEST-ONLY-saved-value");
    HostConfig host = HostConfig::forRouterHost(100500, "name");

    EXPECT_EQ(apply(&host, slotPassword()), Source::STORED);
    EXPECT_EQ(host.username(), QString("operator"));
    EXPECT_TRUE(host.password() == SecureString(QString("TEST-ONLY-saved-value")));
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, CommandLineWinsOverTheSavedCredentialsOfTheBook)
{
    addRouterHost(100500, "operator", "TEST-ONLY-saved-value");
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString("TEST-ONLY-cli-value")));
    host.setExplicitCredentials(true);

    EXPECT_EQ(apply(&host, slotPassword()), Source::EXPLICIT);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password() == SecureString(QString("TEST-ONLY-cli-value")));
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, CommandLineUserNameAloneGoesToTheDialogEvenWithADefault)
{
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("cli-user");
    host.setExplicitCredentials(true);

    EXPECT_EQ(apply(&host, slotPassword()), Source::DIALOG);
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
TEST_F(HostCredentialsPathTest, PortableAndTemporaryHostsGoToTheDialog)
{
    HostConfig portable = HostConfig::forRouterHost(100500, "name");
    portable.setPortable(true);
    EXPECT_EQ(apply(&portable, slotPassword()), Source::DIALOG);
    EXPECT_TRUE(portable.username().isEmpty());
    EXPECT_TRUE(portable.password().isEmpty());

    HostConfig temporary = HostConfig::forRouterHost(kMinTempHostId, "name");
    EXPECT_EQ(apply(&temporary, slotPassword()), Source::DIALOG);
    EXPECT_TRUE(temporary.username().isEmpty());
    EXPECT_TRUE(temporary.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The image of this test is made by the build and never patched: its slot is empty, so a client
// that is not patched asks as before.
TEST_F(HostCredentialsPathTest, UnpatchedImageKeepsTheDialog)
{
    if (secret_slot::checkExitCode() != secret_slot::kExitUnpatched)
        GTEST_SKIP() << "the image of the test holds a patched slot";

    HostConfig host = localHost("192.168.0.10");
    EXPECT_EQ(apply(&host, secret_slot::embeddedPassword()), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

// A host whose record does not read is not a host without credentials: the default of the company
// is not put over it, the user is asked (the record is spoiled by the same way the stores tests do).
TEST_F(HostCredentialsPathTest, LocalHostWithUnreadableRecordGoesToTheDialogWithoutTheDefault)
{
    HostConfig host = localHost("192.168.0.10");
    ASSERT_GT(host.entryId(), 0);
    ASSERT_TRUE(corruptRecordData("local_hosts", host.entryId()));

    EXPECT_EQ(apply(&host, slotPassword()), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, LocalHostWithUnreadableCredentialRecordGoesToTheDialog)
{
    const qint64 credential_id = addCredential("operator", "operator", "TEST-ONLY-saved-value");
    HostConfig host = localHost("192.168.0.10", credential_id);
    ASSERT_TRUE(corruptRecordData("credentials", credential_id));

    EXPECT_EQ(apply(&host, slotPassword()), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, RouterHostWithUnreadableRecordGoesToTheDialogWithoutTheDefault)
{
    addRouterHost(100500, "", "");
    ASSERT_TRUE(corruptRouterHostData(100500));
    HostConfig host = HostConfig::forRouterHost(100500, "name");

    EXPECT_EQ(apply(&host, slotPassword()), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

// A search that never ran is not a search that found nothing: a closed base is FAILED, and the
// default of the company is not put over it either.
TEST_F(HostCredentialsPathTest, RouterHostOfAClosedBaseGoesToTheDialogWithoutTheDefault)
{
    Database closed;
    HostConfig host = HostConfig::forRouterHost(100500, "name");

    EXPECT_EQ(host_credentials::stored(host, closed).state, host_credentials::StoredState::UNREADABLE);
    EXPECT_EQ(host_credentials::apply(&host, slotPassword(), closed), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, LocalHostOfAClosedBaseGoesToTheDialogWithoutTheDefault)
{
    HostConfig host = localHost("192.168.0.10");
    ASSERT_GT(host.entryId(), 0);

    Database closed;
    EXPECT_EQ(host_credentials::stored(host, closed).state, host_credentials::StoredState::UNREADABLE);
    EXPECT_EQ(host_credentials::apply(&host, slotPassword(), closed), Source::DIALOG);
    EXPECT_TRUE(host.username().isEmpty());
    EXPECT_TRUE(host.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The host refused the credentials: the decision of askCredentialsAgain.
TEST_F(HostCredentialsPathTest, RefusalOfAHostWithSavedUserNameDoesNotAskAgain)
{
    addRouterHost(100500, "operator", "TEST-ONLY-saved-value");
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("operator");
    host.setPassword(SecureString(QString("TEST-ONLY-saved-value")));

    EXPECT_FALSE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_EQ(host.username(), QString("operator"));
}

TEST_F(HostCredentialsPathTest, RefusalOfTheDefaultAsksWithoutTheDefaultAndWithoutTheRefusedPassword)
{
    // No record: the connection went with the default and the host refused it.
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    ASSERT_EQ(apply(&host, slotPassword()), Source::DEFAULT);

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, RefusalWithAnUnreadableRecordAsks)
{
    addRouterHost(100500, "operator", "TEST-ONLY-saved-value");
    ASSERT_TRUE(corruptRouterHostData(100500));
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("operator");
    host.setPassword(SecureString(QString("TEST-ONLY-saved-value")));

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, RefusalWithAClosedBaseAsks)
{
    Database closed;
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setPassword(SecureString(QString("TEST-ONLY-refused-value")));

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, closed));
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, RefusalOfTheCommandLineAsksEvenWithASavedRecord)
{
    addRouterHost(100500, "operator", "TEST-ONLY-saved-value");
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("cli-user");
    host.setPassword(SecureString(QString("TEST-ONLY-cli-value")));
    host.setExplicitCredentials(true);

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_EQ(host.username(), QString("cli-user"));
    EXPECT_TRUE(host.password().isEmpty());
}

TEST_F(HostCredentialsPathTest, RefusalOfAConnectionByIdDropsTheIdUserName)
{
    HostConfig host = HostConfig::forRouterHost(100500, "name");
    host.setUsername("#100500");

    EXPECT_TRUE(host_credentials::prepareAskAgain(&host, db_));
    EXPECT_TRUE(host.username().isEmpty());
}
