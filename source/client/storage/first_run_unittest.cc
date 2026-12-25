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

#include "client/storage/first_run.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QSet>
#include <QTemporaryDir>
#include <QUuid>

#include <gtest/gtest.h>

#include <array>
#include <memory>
#include <string>

#include "base/crypto/data_cryptor.h"
#include "base/crypto/random.h"
#include "base/sql/sql_database.h"
#include "client/router/router_test_fixture.h"
#include "client/storage/database_test_base.h"
#include "client/storage/master_password.h"
#include "client/storage/router_store.h"
#include "client/storage/secret_slot.h"
#include "client/storage/settings_store.h"
#include "client/storage/unlock_store.h"
#include "client/storage/user_settings.h"
#include "proto/router.h"

namespace {

const char kMasterPassword[] = "Password123";

//--------------------------------------------------------------------------------------------------
// What no keystore does: keeps nothing.
FirstRun::Keystore brokenKeystore()
{
    FirstRun::Keystore keystore;
    keystore.encrypt = [](const QByteArray&, QByteArray*) { return false; };
    keystore.decrypt = [](const QByteArray&, QByteArray*) { return false; };
    return keystore;
}

//--------------------------------------------------------------------------------------------------
// A keystore that encrypts |good_encrypts| times and decrypts |good_decrypts| times, and refuses after
// that. The first call of each is the check before the work, so the check passes and the work does not.
FirstRun::Keystore keystoreFailingAfter(int good_encrypts, int good_decrypts)
{
    auto encrypts = std::make_shared<int>(0);
    auto decrypts = std::make_shared<int>(0);

    FirstRun::Keystore keystore;

    keystore.encrypt = [=](const QByteArray& plaintext, QByteArray* ciphertext)
    {
        if ((*encrypts)++ >= good_encrypts)
            return false;

        *ciphertext = QByteArray("sealed:") + plaintext;
        return true;
    };

    keystore.decrypt = [=](const QByteArray& ciphertext, QByteArray* plaintext)
    {
        if ((*decrypts)++ >= good_decrypts)
            return false;

        *plaintext = ciphertext.mid(7);
        return true;
    };

    return keystore;
}

} // namespace

class FirstRunTest : public testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_TRUE(dir_.isValid());

        DataCryptor::instance().setKey(SecureByteArray(Random::byteArray(32)));
        DatabaseTestPeer::setDirectory(dir_.path());
        UserSettings().setDefaultDatabase(QString());
    }

    void TearDown() override
    {
        // The file of the database is held open by the connection until it is closed.
        Database::select(QString());
    }

    QStringList files() const
    {
        return QDir(dir_.path()).entryList(QDir::Files, QDir::Name);
    }

    QStringList databaseFiles() const
    {
        return QDir(dir_.path()).entryList({ "*.db3" }, QDir::Files, QDir::Name);
    }

    QByteArray hashOf(const QString& name) const
    {
        QFile file(QDir(dir_.path()).filePath(name));
        EXPECT_TRUE(file.open(QIODevice::ReadOnly));
        return QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256);
    }

    // A database of a user: it has a name, a master password, a host and a router with a password.
    QString makeUserDatabase(const QString& name)
    {
        const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);

        EXPECT_TRUE(Database::create(id));
        Database::select(id);

        EXPECT_TRUE(SettingsStore().setName(name));
        EXPECT_EQ(MasterPassword::setNew(SecureString(QString(kMasterPassword))), MasterPassword::Result::SUCCESS);

        RouterConfig router;
        router.setAddress("router.example.com");
        router.setUsername("router-user");
        router.setPassword(SecureString("router-secret"));
        EXPECT_TRUE(RouterStore().save(router));

        Database::select(QString());
        return id;
    }

    // What a new start of the program sees: nothing is selected and the key of the process is gone.
    void restart(const QString& id)
    {
        Database::select(id);
        DataCryptor::instance().setKey(SecureByteArray(Random::byteArray(32)));
    }

    QTemporaryDir dir_;
};

//--------------------------------------------------------------------------------------------------
TEST_F(FirstRunTest, EmptyDirectoryGetsTheDatabaseWithTheDefaults)
{
    ASSERT_TRUE(databaseFiles().isEmpty());

    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    const QList<Database::Info> list = Database::list();
    ASSERT_EQ(list.size(), 1);

    const Database::Info& info = list.first();
    EXPECT_EQ(QUuid::fromString(info.id).toString(QUuid::WithoutBraces), info.id);
    EXPECT_EQ(info.name, QString("Database #1"));
    EXPECT_TRUE(info.has_password);
    EXPECT_TRUE(info.auto_unlock);
    EXPECT_EQ(Database::defaultId(), info.id);

    // Nothing but the database is left in the directory.
    EXPECT_EQ(databaseFiles().size(), 1);
    EXPECT_FALSE(FirstRun::isUnfinished(QDir(dir_.path()).filePath(info.id + ".db3")));

    Database::select(info.id);
    EXPECT_TRUE(MasterPassword::isSet());
    EXPECT_TRUE(MasterPassword::isAutoUnlockEnabled());
}

//--------------------------------------------------------------------------------------------------
// The router is the one of the company, with no password: the settings show the rest and ask for
// the password, and the program does not pretend that it is connected.
TEST_F(FirstRunTest, RouterIsFilledAndWaitsForThePassword)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    Database::select(Database::defaultId());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);

    EXPECT_EQ(router.address(), QString("asp.sprt-service.ru"));
    EXPECT_EQ(router.username(), QString("sprt"));
    EXPECT_EQ(router.sessionType(), proto::router::SESSION_TYPE_MANAGER);
    EXPECT_TRUE(router.isEnabled());
    EXPECT_FALSE(router.isSyncEnabled());
    EXPECT_TRUE(router.password().isEmpty());
    EXPECT_TRUE(router.syncStorageId().isEmpty());

    // No connection is attempted before the password is there.
    EXPECT_FALSE(router.isValid());

    // The user enters the password and saves, as the settings do: the record is whole.
    router.setPassword(SecureString("entered-by-the-user"));
    ASSERT_TRUE(RouterStore().save(router));

    RouterConfig saved;
    ASSERT_EQ(RouterStore().find(&saved), Database::FindResult::FOUND);
    EXPECT_TRUE(saved.isValid());
    EXPECT_EQ(saved.address(), QString("asp.sprt-service.ru"));
    EXPECT_EQ(saved.password(), SecureString("entered-by-the-user"));
}

//--------------------------------------------------------------------------------------------------
// The next start opens the database with the key of the keystore, with no question asked.
TEST_F(FirstRunTest, NextStartUnlocksByItself)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    const QString id = Database::defaultId();

    Database::select(id);
    const SecureByteArray key = MasterPassword::currentKey();
    ASSERT_FALSE(key.isEmpty());

    restart(id);
    ASSERT_NE(MasterPassword::currentKey(), key);

    EXPECT_TRUE(MasterPassword::autoUnlock());
    EXPECT_EQ(MasterPassword::currentKey(), key);

    // The records are readable with that key.
    RouterConfig router;
    EXPECT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.address(), QString("asp.sprt-service.ru"));
}

//--------------------------------------------------------------------------------------------------
// The master password is neither the fixed one of the earlier design nor one that a person types.
TEST_F(FirstRunTest, MasterPasswordIsNotAKnownOne)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    Database::select(Database::defaultId());

    for (const char* guess : { kMasterPassword, "Password1", "Aspia123456", "sprt", "Manager" })
    {
        EXPECT_EQ(MasterPassword::unlock(SecureString(QString(guess))), MasterPassword::Result::INVALID_PASSWORD);
    }
}

//--------------------------------------------------------------------------------------------------
TEST_F(FirstRunTest, GeneratedPasswordIsLongRandomAndSafe)
{
    QSet<QString> seen;
    QSet<QChar> characters;

    for (int i = 0; i < 100; ++i)
    {
        const SecureString password = FirstRun::generatePassword();
        const QString& text = password.toString();

        ASSERT_EQ(text.size(), FirstRun::kPasswordLength);
        EXPECT_TRUE(MasterPassword::isSafePassword(password));

        for (const QChar character : text)
        {
            EXPECT_TRUE(character.isLetterOrNumber() && character.unicode() < 128) << "not a plain character";
            characters.insert(character);
        }

        seen.insert(text);
    }

    // 100 passwords of 32 characters: no repeats, and the whole alphabet is used.
    EXPECT_EQ(seen.size(), 100);
    EXPECT_GT(characters.size(), 55);
}

//--------------------------------------------------------------------------------------------------
// Two computers get two keys and two names of files.
TEST_F(FirstRunTest, EveryFirstStartGetsAnotherKeyAndId)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);
    const QString first_id = Database::defaultId();
    Database::select(first_id);
    const SecureByteArray first_key = MasterPassword::currentKey();

    Database::select(QString());
    ASSERT_TRUE(Database::remove(first_id));
    ASSERT_TRUE(databaseFiles().isEmpty());

    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);
    const QString second_id = Database::defaultId();
    Database::select(second_id);

    EXPECT_NE(first_id, second_id);
    EXPECT_NE(first_key, MasterPassword::currentKey());
}

//--------------------------------------------------------------------------------------------------
// The second start finds the database and writes nothing: the file is the same to the byte.
TEST_F(FirstRunTest, SecondRunChangesNothing)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    const QStringList names = databaseFiles();
    ASSERT_EQ(names.size(), 1);

    Database::select(QString());
    const QByteArray before = hashOf(names.first());
    const QString default_id = Database::defaultId();

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);
    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), names);
    EXPECT_EQ(hashOf(names.first()), before);
    EXPECT_EQ(Database::defaultId(), default_id);
}

//--------------------------------------------------------------------------------------------------
// What the user put into the database, and the password of the router the user entered, stay.
TEST_F(FirstRunTest, SecondRunKeepsTheRouterThatTheUserChanged)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    Database::select(Database::defaultId());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    router.setAddress("another.example.com");
    router.setPassword(SecureString("entered-by-the-user"));
    ASSERT_TRUE(RouterStore().save(router));

    const QString id = Database::defaultId();
    restart(id);

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig after;
    ASSERT_EQ(RouterStore().find(&after), Database::FindResult::FOUND);
    EXPECT_EQ(after.address(), QString("another.example.com"));
    EXPECT_EQ(after.password(), SecureString("entered-by-the-user"));
}

//--------------------------------------------------------------------------------------------------
// A database of the user is not touched, whatever the default is.
TEST_F(FirstRunTest, ExistingDatabaseIsNotChanged)
{
    const QString id = makeUserDatabase("Mine");
    const QString file_name = id + ".db3";
    const QByteArray before = hashOf(file_name);

    UserSettings().setDefaultDatabase(id);

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), QStringList({ file_name }));
    EXPECT_EQ(hashOf(file_name), before);
    EXPECT_EQ(Database::defaultId(), id);

    // The user's own password still opens it, and the router is the user's.
    Database::select(id);
    ASSERT_EQ(MasterPassword::unlock(SecureString(QString(kMasterPassword))), MasterPassword::Result::SUCCESS);
    EXPECT_FALSE(MasterPassword::isAutoUnlockEnabled());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.address(), QString("router.example.com"));
    EXPECT_EQ(router.password(), SecureString("router-secret"));
    EXPECT_EQ(SettingsStore().name(), QString("Mine"));
}

//--------------------------------------------------------------------------------------------------
// There is no default, and there is a database: the file is not a reason to make another one.
TEST_F(FirstRunTest, ExistingDatabaseWithoutDefaultIsNotChanged)
{
    const QString id = makeUserDatabase("Mine");
    const QString file_name = id + ".db3";
    const QByteArray before = hashOf(file_name);

    UserSettings().setDefaultDatabase(QString());

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), QStringList({ file_name }));
    EXPECT_EQ(hashOf(file_name), before);
}

//--------------------------------------------------------------------------------------------------
// The default names a database that is gone, and others are there.
TEST_F(FirstRunTest, ExistingDatabasesAreNotChangedWhenTheDefaultIsGone)
{
    const QString first = makeUserDatabase("First");
    const QString second = makeUserDatabase("Second");

    const QByteArray first_hash = hashOf(first + ".db3");
    const QByteArray second_hash = hashOf(second + ".db3");

    UserSettings().setDefaultDatabase("11111111-1111-4111-8111-111111111111");

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles().size(), 2);
    EXPECT_EQ(hashOf(first + ".db3"), first_hash);
    EXPECT_EQ(hashOf(second + ".db3"), second_hash);
}

//--------------------------------------------------------------------------------------------------
// A file that is not a database of ours, with a name that is not an identifier, still says that the
// directory is not empty: whatever it holds is not ours to bury under a new database.
TEST_F(FirstRunTest, FileOfAnOddNameStopsTheFirstStart)
{
    {
        QFile file(QDir(dir_.path()).filePath("old-book.db3"));
        ASSERT_TRUE(file.open(QIODevice::WriteOnly));
        ASSERT_EQ(file.write("not a database"), 14);
    }

    const QByteArray before = hashOf("old-book.db3");

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), QStringList({ "old-book.db3" }));
    EXPECT_EQ(hashOf("old-book.db3"), before);
}

//--------------------------------------------------------------------------------------------------
// A damaged database of the user is no reason to make another one either.
TEST_F(FirstRunTest, DamagedDatabaseStopsTheFirstStart)
{
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    {
        QFile file(QDir(dir_.path()).filePath(id + ".db3"));
        ASSERT_TRUE(file.open(QIODevice::WriteOnly));
        ASSERT_EQ(file.write("damaged"), 7);
    }

    const QByteArray before = hashOf(id + ".db3");

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), QStringList({ id + ".db3" }));
    EXPECT_EQ(hashOf(id + ".db3"), before);
}

//--------------------------------------------------------------------------------------------------
// The keystore does not work (DPAPI is refused): nothing is created, the default is not set, and
// the answer tells why. The first start stays possible once the keystore works.
TEST_F(FirstRunTest, BrokenKeystoreCreatesNothing)
{
    EXPECT_EQ(FirstRun::run(brokenKeystore()), FirstRun::Result::KEYSTORE_UNAVAILABLE);

    EXPECT_TRUE(databaseFiles().isEmpty());
    EXPECT_TRUE(Database::list().isEmpty());
    EXPECT_TRUE(Database::defaultId().isEmpty());

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::DONE);
    EXPECT_EQ(databaseFiles().size(), 1);
}

//--------------------------------------------------------------------------------------------------
// A keystore with no functions is as good as a broken one.
TEST_F(FirstRunTest, KeystoreWithoutFunctionsCreatesNothing)
{
    EXPECT_EQ(FirstRun::run(FirstRun::Keystore()), FirstRun::Result::KEYSTORE_UNAVAILABLE);
    EXPECT_TRUE(databaseFiles().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The keystore passes the check and then refuses the key of the database. The database made for the
// key is removed, or it would stay a database that nothing opens: the password is random.
TEST_F(FirstRunTest, KeystoreThatRefusesTheKeyLeavesNoDatabase)
{
    UserSettings().setDefaultDatabase("22222222-2222-4222-8222-222222222222");

    EXPECT_EQ(FirstRun::run(keystoreFailingAfter(1, 100)), FirstRun::Result::KEYSTORE_UNAVAILABLE);

    EXPECT_TRUE(databaseFiles().isEmpty());
    EXPECT_TRUE(files().isEmpty());
    EXPECT_EQ(Database::defaultId(), QString("22222222-2222-4222-8222-222222222222"));

    // The next start can make it.
    EXPECT_EQ(FirstRun::run(), FirstRun::Result::DONE);
    EXPECT_EQ(databaseFiles().size(), 1);
}

//--------------------------------------------------------------------------------------------------
// The keystore keeps the key and then does not give it back.
TEST_F(FirstRunTest, KeystoreThatDoesNotGiveTheKeyBackLeavesNoDatabase)
{
    EXPECT_EQ(FirstRun::run(keystoreFailingAfter(100, 1)), FirstRun::Result::KEYSTORE_UNAVAILABLE);

    EXPECT_TRUE(databaseFiles().isEmpty());
    EXPECT_TRUE(files().isEmpty());
    EXPECT_TRUE(Database::defaultId().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The keystore gives back something, but not the key: the database would not open, so it is not kept.
TEST_F(FirstRunTest, KeystoreThatGivesAnotherKeyLeavesNoDatabase)
{
    auto calls = std::make_shared<int>(0);

    FirstRun::Keystore keystore;
    keystore.encrypt = [](const QByteArray& plaintext, QByteArray* ciphertext)
    {
        *ciphertext = plaintext;
        return true;
    };
    keystore.decrypt = [calls](const QByteArray& ciphertext, QByteArray* plaintext)
    {
        // The check before the work gets the right answer, the database gets another key.
        *plaintext = (*calls)++ == 0 ? ciphertext : Random::byteArray(32);
        return true;
    };

    EXPECT_EQ(FirstRun::run(keystore), FirstRun::Result::KEYSTORE_UNAVAILABLE);

    EXPECT_TRUE(databaseFiles().isEmpty());
    EXPECT_TRUE(files().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// A failure of the first start must not destroy a database the user has made since: the removal is
// of the file the failed start made, found by the identifier, and of nothing else.
TEST_F(FirstRunTest, FailedFirstStartRemovesOnlyItsOwnFile)
{
    const QString note = QDir(dir_.path()).filePath("notes.txt");
    {
        QFile file(note);
        ASSERT_TRUE(file.open(QIODevice::WriteOnly));
        ASSERT_EQ(file.write("keep"), 4);
    }

    EXPECT_EQ(FirstRun::run(keystoreFailingAfter(1, 100)), FirstRun::Result::KEYSTORE_UNAVAILABLE);

    EXPECT_TRUE(QFile::exists(note));
    EXPECT_TRUE(databaseFiles().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// A start that was killed before it finished leaves a database that no one can open, and nothing
// else. The next start removes it and makes a good one.
TEST_F(FirstRunTest, UnfinishedFirstStartIsRedone)
{
    const QString leftover = makeUserDatabase("Database #1");
    const QString leftover_path = QDir(dir_.path()).filePath(leftover + ".db3");

    {
        SqlDatabase raw;
        ASSERT_TRUE(raw.open(leftover_path));
        ASSERT_TRUE(raw.exec("INSERT OR REPLACE INTO settings (name, value) VALUES ('first_run_pending', '1')"));
    }

    ASSERT_TRUE(FirstRun::isUnfinished(leftover_path));

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    const QStringList names = databaseFiles();
    ASSERT_EQ(names.size(), 1);
    EXPECT_NE(names.first(), leftover + ".db3");
    EXPECT_FALSE(QFile::exists(leftover_path));

    EXPECT_EQ(Database::defaultId() + ".db3", names.first());
    EXPECT_FALSE(FirstRun::isUnfinished(QDir(dir_.path()).filePath(names.first())));
}

//--------------------------------------------------------------------------------------------------
// The mark counts only when the leftover is alone: next to a database of the user it is not removed.
TEST_F(FirstRunTest, UnfinishedMarkNextToAnotherDatabaseRemovesNothing)
{
    const QString user_id = makeUserDatabase("Mine");
    const QString marked_id = makeUserDatabase("Marked");
    const QString marked_path = QDir(dir_.path()).filePath(marked_id + ".db3");

    {
        SqlDatabase raw;
        ASSERT_TRUE(raw.open(marked_path));
        ASSERT_TRUE(raw.exec("INSERT OR REPLACE INTO settings (name, value) VALUES ('first_run_pending', '1')"));
    }

    const QByteArray user_hash = hashOf(user_id + ".db3");
    const QByteArray marked_hash = hashOf(marked_id + ".db3");

    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles().size(), 2);
    EXPECT_EQ(hashOf(user_id + ".db3"), user_hash);
    EXPECT_EQ(hashOf(marked_id + ".db3"), marked_hash);
}

//--------------------------------------------------------------------------------------------------
// A finished database never carries the mark that makes it a leftover.
TEST_F(FirstRunTest, FinishedMarkDoesNotMakeALeftover)
{
    const QString id = makeUserDatabase("Mine");
    const QString path = QDir(dir_.path()).filePath(id + ".db3");

    EXPECT_FALSE(FirstRun::isUnfinished(path));

    {
        SqlDatabase raw;
        ASSERT_TRUE(raw.open(path));
        ASSERT_TRUE(raw.exec("INSERT OR REPLACE INTO settings (name, value) VALUES ('first_run_pending', '0')"));
    }

    EXPECT_FALSE(FirstRun::isUnfinished(path));
    EXPECT_EQ(FirstRun::run(), FirstRun::Result::NOT_NEEDED);
    EXPECT_EQ(databaseFiles().size(), 1);
}

//--------------------------------------------------------------------------------------------------
// The master password is changed some day, and every record is read and written back under the new
// key. The router with no password must go through that: a refusal would make the password of the
// database impossible to change before the password of the router is entered.
TEST_F(FirstRunTest, RouterWithoutAPasswordSurvivesAChangeOfTheMasterKey)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    const QString id = Database::defaultId();
    Database::select(id);
    ASSERT_TRUE(MasterPassword::autoUnlock());

    ASSERT_EQ(reencrypt(Database::instance(), SecureByteArray(Random::byteArray(32)),
                        Random::byteArray(32), Random::byteArray(48)),
              Database::ReencryptResult::DONE);

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.address(), QString("asp.sprt-service.ru"));
    EXPECT_EQ(router.username(), QString("sprt"));
    EXPECT_TRUE(router.password().isEmpty());
}

//--------------------------------------------------------------------------------------------------
// The store does not take a router without the password from the user's own save.
TEST_F(FirstRunTest, UserSaveOfARouterWithoutPasswordStaysRefused)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);

    router.setAddress("another.example.com");
    EXPECT_FALSE(RouterStore().save(router));

    RouterConfig after;
    ASSERT_EQ(RouterStore().find(&after), Database::FindResult::FOUND);
    EXPECT_EQ(after.address(), QString("asp.sprt-service.ru"));
}

//--------------------------------------------------------------------------------------------------
// The tests below put a made-up value into the slot. The real password is never used here.
namespace {

const char kDummyRouterPassword[] = "TEST-ONLY-not-a-real-password-0123";

//--------------------------------------------------------------------------------------------------
std::array<uint8_t, secret_slot::kSlotSize> slotWith(const std::string& password)
{
    std::array<uint8_t, secret_slot::kSlotSize> slot;
    EXPECT_TRUE(secret_slot::makeFilled(
        slot.data(), reinterpret_cast<const uint8_t*>(password.data()), password.size()));
    return slot;
}

} // namespace

//--------------------------------------------------------------------------------------------------
// The password of the slot goes into the router of the first start: the record is whole, the router
// connects by itself, and the rest of the record is what it was.
TEST_F(FirstRunTest, RouterTakesThePasswordOfTheSlot)
{
    const auto slot = slotWith(kDummyRouterPassword);
    const SecureString password = secret_slot::passwordFrom(slot.data(), slot.size());
    ASSERT_FALSE(password.isEmpty());

    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), password), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);

    EXPECT_EQ(router.address(), QString("asp.sprt-service.ru"));
    EXPECT_EQ(router.username(), QString("sprt"));
    EXPECT_EQ(router.sessionType(), proto::router::SESSION_TYPE_MANAGER);
    EXPECT_TRUE(router.isEnabled());
    EXPECT_FALSE(router.isSyncEnabled());
    EXPECT_EQ(router.password(), SecureString(QString(kDummyRouterPassword)));
    EXPECT_TRUE(router.isValid());
}

//--------------------------------------------------------------------------------------------------
// The password is kept in the database encrypted: it is nowhere in the file as it is.
TEST_F(FirstRunTest, PasswordOfTheSlotIsNotInTheFileAsText)
{
    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), SecureString(QString(kDummyRouterPassword))),
              FirstRun::Result::DONE);

    Database::select(QString());

    for (const QString& name : QDir(dir_.path()).entryList(QDir::Files))
    {
        QFile file(QDir(dir_.path()).filePath(name));
        ASSERT_TRUE(file.open(QIODevice::ReadOnly));
        EXPECT_FALSE(file.readAll().contains(kDummyRouterPassword)) << name.toStdString();
    }
}

//--------------------------------------------------------------------------------------------------
// The slot as the build leaves it gives no password, so the router is the one that waits for the
// user. Nothing of the slot (its text, the marker) becomes a password.
TEST_F(FirstRunTest, EmptySlotLeavesTheRouterWithoutAPassword)
{
    std::array<uint8_t, secret_slot::kSlotSize> slot;
    secret_slot::makeEmpty(slot.data());

    secret_slot::Status status = secret_slot::Status::VALID;
    const SecureString password = secret_slot::passwordFrom(slot.data(), slot.size(), &status);
    EXPECT_EQ(status, secret_slot::Status::UNPATCHED);
    ASSERT_TRUE(password.isEmpty());

    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), password), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_TRUE(router.password().isEmpty());
    EXPECT_FALSE(router.isValid());
}

//--------------------------------------------------------------------------------------------------
// A damaged slot is the same as an empty one: whatever was left in it is not used.
TEST_F(FirstRunTest, DamagedSlotLeavesTheRouterWithoutAPassword)
{
    auto slot = slotWith(kDummyRouterPassword);
    slot[secret_slot::kPayloadOffset] ^= 0x01;

    const SecureString password = secret_slot::passwordFrom(slot.data(), slot.size());
    ASSERT_TRUE(password.isEmpty());

    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), password), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_TRUE(router.password().isEmpty());
    EXPECT_FALSE(router.isValid());
}

//--------------------------------------------------------------------------------------------------
// The image of the tests is built with the slot empty, so the first start of the program as it is
// makes the router without a password.
TEST_F(FirstRunTest, ImageWithTheSlotAsBuiltMakesTheRouterWithoutAPassword)
{
    ASSERT_EQ(FirstRun::run(), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_TRUE(router.password().isEmpty());
    EXPECT_FALSE(router.isValid());
}

//--------------------------------------------------------------------------------------------------
// The longest password the slot holds goes through whole.
TEST_F(FirstRunTest, LongestPasswordOfTheSlotIsKeptWhole)
{
    const std::string text(secret_slot::kPayloadSize, 'k');
    const auto slot = slotWith(text);
    const SecureString password = secret_slot::passwordFrom(slot.data(), slot.size());
    ASSERT_EQ(password.size(), static_cast<qsizetype>(secret_slot::kPayloadSize));

    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), password), FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.password(), password);
    EXPECT_TRUE(router.isValid());
}

//--------------------------------------------------------------------------------------------------
// The router with the password of the slot goes through a change of the master key as it is.
TEST_F(FirstRunTest, RouterWithThePasswordOfTheSlotSurvivesAChangeOfTheMasterKey)
{
    ASSERT_EQ(FirstRun::run(FirstRun::Keystore::system(), SecureString(QString(kDummyRouterPassword))),
              FirstRun::Result::DONE);

    Database::select(Database::defaultId());
    ASSERT_TRUE(MasterPassword::autoUnlock());

    ASSERT_EQ(reencrypt(Database::instance(), SecureByteArray(Random::byteArray(32)),
                        Random::byteArray(32), Random::byteArray(48)),
              Database::ReencryptResult::DONE);

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.password(), SecureString(QString(kDummyRouterPassword)));
}

//--------------------------------------------------------------------------------------------------
// The slot is for the first start only: a database that exists is not touched, with the password in
// the slot or without it, and the router of the user keeps its own password.
TEST_F(FirstRunTest, PasswordOfTheSlotDoesNotChangeAnExistingDatabase)
{
    const QString id = makeUserDatabase("Mine");
    const QString file_name = id + ".db3";
    const QByteArray before = hashOf(file_name);

    UserSettings().setDefaultDatabase(id);

    EXPECT_EQ(FirstRun::run(FirstRun::Keystore::system(), SecureString(QString(kDummyRouterPassword))),
              FirstRun::Result::NOT_NEEDED);

    EXPECT_EQ(databaseFiles(), QStringList({ file_name }));
    EXPECT_EQ(hashOf(file_name), before);

    Database::select(id);
    ASSERT_EQ(MasterPassword::unlock(SecureString(QString(kMasterPassword))), MasterPassword::Result::SUCCESS);

    RouterConfig router;
    ASSERT_EQ(RouterStore().find(&router), Database::FindResult::FOUND);
    EXPECT_EQ(router.address(), QString("router.example.com"));
    EXPECT_EQ(router.password(), SecureString("router-secret"));
}
