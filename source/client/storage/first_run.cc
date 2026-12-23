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

#include <QDir>
#include <QFile>
#include <QUuid>

#include <array>
#include <utility>

#include "base/logging.h"
#include "base/crypto/os_crypt.h"
#include "base/crypto/random.h"
#include "base/crypto/secure_memory.h"
#include "base/crypto/secure_string.h"
#include "base/sql/sql_database.h"
#include "base/sql/sql_query.h"
#include "client/storage/database_store.h"
#include "client/storage/master_password.h"
#include "client/storage/router_store.h"
#include "client/storage/secret_slot.h"
#include "client/storage/settings_store.h"
#include "client/storage/unlock_store.h"
#include "client/storage/user_settings.h"
#include "proto/router.h"

namespace {

// While the value is set, the first start of the database is not finished. The password of such a
// database is known to no one, and it holds nothing but what the first start wrote.
constexpr char kSettingPending[] = "first_run_pending";
constexpr char kPending[] = "1";
constexpr char kFinished[] = "0";

// The alphabet of the password has 62 characters.
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
constexpr quint32 kAlphabetSize = sizeof(kAlphabet) - 1;

// The largest multiple of the alphabet size that a byte holds. A byte at or above it is dropped, so
// that no character is more likely than another.
constexpr quint32 kByteLimit = 256 - (256 % kAlphabetSize);

class FirstRunStore final : public DatabaseStore
{
public:
    explicit FirstRunStore(Database& db)
        : DatabaseStore(db)
    {
        // Nothing
    }

    bool setPending(bool pending)
    {
        return writeSetting(kSettingPending, QString::fromLatin1(pending ? kPending : kFinished));
    }
};

//--------------------------------------------------------------------------------------------------
// The keystore keeps a key and gives it back.
bool keystoreWorks(const FirstRun::Keystore& keystore)
{
    if (!keystore.encrypt || !keystore.decrypt)
        return false;

    QByteArray probe(32, '\0');
    if (!Random::fillBuffer(probe.data(), static_cast<size_t>(probe.size())))
        return false;

    QByteArray sealed;
    QByteArray opened;

    const bool works = keystore.encrypt(probe, &sealed) && !sealed.isEmpty() &&
                       keystore.decrypt(sealed, &opened) && opened == probe;

    memZero(&probe);
    memZero(&opened);
    return works;
}

//--------------------------------------------------------------------------------------------------
// The file of the database with what the engine leaves beside it.
bool removeDatabaseFiles(const QString& file_path)
{
    for (const char* suffix : { "-journal", "-wal", "-shm" })
    {
        const QString side_path = file_path + QString::fromLatin1(suffix);
        if (QFile::exists(side_path) && !QFile::remove(side_path))
            LOG(WARNING) << "Unable to remove" << side_path;
    }

    return !QFile::exists(file_path) || QFile::remove(file_path);
}

//--------------------------------------------------------------------------------------------------
// Fills the database |id| that is made and empty. Nothing of what is written here is logged.
// |router_password| is the password of the router from the secret slot, empty when there is none.
FirstRun::Result setUp(const QString& id, const SecureString& password, const SecureString& router_password,
                       const FirstRun::Keystore& keystore)
{
    Database::select(id);

    Database& db = Database::instance();
    if (!db.isValid())
    {
        LOG(ERROR) << "Unable to open the new database";
        return FirstRun::Result::FAILED;
    }

    // The mark goes first: a start that stops anywhere below leaves a database that says so.
    FirstRunStore state(db);
    if (!state.setPending(true))
    {
        LOG(ERROR) << "Unable to mark the new database";
        return FirstRun::Result::FAILED;
    }

    if (MasterPassword::setNew(password) != MasterPassword::Result::SUCCESS)
    {
        LOG(ERROR) << "Unable to set the master password";
        return FirstRun::Result::FAILED;
    }

    // The key goes to the keystore, and what the keystore gave back is tried on the database the way
    // the next start does. Only a database that opens by itself is kept.
    const SecureByteArray key = MasterPassword::currentKey();
    if (key.isEmpty())
    {
        LOG(ERROR) << "The new database has no key";
        return FirstRun::Result::FAILED;
    }

    QByteArray blob;
    if (!keystore.encrypt(key.toByteArray(), &blob) || blob.isEmpty())
    {
        LOG(ERROR) << "The keystore of the system did not keep the key";
        return FirstRun::Result::KEYSTORE_UNAVAILABLE;
    }

    UnlockStore unlock_store(db);
    if (!unlock_store.setAutoUnlockBlob(blob) || unlock_store.autoUnlockBlob() != blob)
    {
        LOG(ERROR) << "Unable to write the key of the automatic unlock";
        return FirstRun::Result::FAILED;
    }

    QByteArray opened;
    if (!keystore.decrypt(blob, &opened))
    {
        LOG(ERROR) << "The keystore of the system did not give the key back";
        return FirstRun::Result::KEYSTORE_UNAVAILABLE;
    }

    if (!MasterPassword::unlockWithKey(SecureByteArray(std::move(opened))))
    {
        LOG(ERROR) << "The key of the keystore does not open the new database";
        return FirstRun::Result::KEYSTORE_UNAVAILABLE;
    }

    // The password of the router is the one of the secret slot. Without it the field stays empty for
    // the user to enter. The text of the password is neither logged nor kept after the record is written.
    RouterConfig router;
    router.setAddress(QString::fromLatin1(FirstRun::kRouterAddress));
    router.setUsername(QString::fromLatin1(FirstRun::kRouterUserName));
    router.setSessionType(proto::router::SESSION_TYPE_MANAGER);
    router.setEnabled(true);
    router.setSyncEnabled(false);
    router.setPassword(router_password);

    RouterStore router_store(db);
    if (!router_store.saveInitial(router))
    {
        LOG(ERROR) << "Unable to write the router";
        return FirstRun::Result::FAILED;
    }

    RouterConfig stored;
    if (router_store.find(&stored) != Database::FindResult::FOUND ||
        stored.address() != router.address() || stored.username() != router.username() ||
        stored.sessionType() != router.sessionType() || !stored.isEnabled() || stored.isSyncEnabled() ||
        stored.password() != router_password)
    {
        LOG(ERROR) << "The router is not what was written";
        return FirstRun::Result::FAILED;
    }

    // A router with the password is whole and connects by itself; one without it waits for the user.
    if (router_password.isEmpty() ? stored.isValid() : !stored.isValid())
    {
        LOG(ERROR) << "The router is not in the state that the password of the slot asks for";
        return FirstRun::Result::FAILED;
    }

    if (!SettingsStore(db).setName(QString::fromLatin1(FirstRun::kDatabaseName)))
    {
        LOG(ERROR) << "Unable to write the name of the database";
        return FirstRun::Result::FAILED;
    }

    if (!Database::setDefaultId(id))
    {
        LOG(ERROR) << "Unable to make the database the default";
        return FirstRun::Result::FAILED;
    }

    if (!state.setPending(false))
    {
        LOG(ERROR) << "Unable to finish the first start";
        return FirstRun::Result::FAILED;
    }

    return FirstRun::Result::DONE;
}

} // namespace

//--------------------------------------------------------------------------------------------------
// static
FirstRun::Keystore FirstRun::Keystore::system()
{
    Keystore keystore;

    keystore.encrypt = [](const QByteArray& plaintext, QByteArray* ciphertext)
    {
        return OSCrypt::encryptBytes(plaintext, ciphertext);
    };

    keystore.decrypt = [](const QByteArray& ciphertext, QByteArray* plaintext)
    {
        return OSCrypt::decryptBytes(ciphertext, plaintext);
    };

    return keystore;
}

//--------------------------------------------------------------------------------------------------
// static
SecureString FirstRun::generatePassword()
{
    for (int attempt = 0; attempt < 16; ++attempt)
    {
        QByteArray characters;
        characters.reserve(kPasswordLength);

        while (characters.size() < kPasswordLength)
        {
            std::array<quint8, 64> bytes;
            if (!Random::fillBuffer(bytes.data(), bytes.size()))
            {
                LOG(ERROR) << "The random generator failed";
                memZero(&characters);
                return SecureString();
            }

            for (quint8 value : bytes)
            {
                if (value >= kByteLimit || characters.size() >= kPasswordLength)
                    continue;

                characters.append(kAlphabet[value % kAlphabetSize]);
            }

            memZero(bytes.data(), bytes.size());
        }

        QString text = QString::fromLatin1(characters);
        memZero(&characters);

        SecureString password(std::move(text));
        if (MasterPassword::isSafePassword(password))
            return password;
    }

    return SecureString();
}

//--------------------------------------------------------------------------------------------------
// static
bool FirstRun::isUnfinished(const QString& file_path)
{
    SqlDatabase db;
    if (!db.open(file_path, SqlDatabase::OpenMode::READ_ONLY))
        return false;

    SqlQuery query(db, "SELECT value FROM settings WHERE name=?");
    query.addText(std::string_view(kSettingPending));

    return query.next() == SqlQuery::StepResult::ROW && query.columnTextView(0) == kPending;
}

//--------------------------------------------------------------------------------------------------
// static
FirstRun::Result FirstRun::run()
{
    return run(Keystore::system());
}

//--------------------------------------------------------------------------------------------------
// static
FirstRun::Result FirstRun::run(const Keystore& keystore)
{
    // The password of the slot lives in the secure string only for the length of this call; the copy
    // of the slot that it was read from is cleaned at once. An empty or a damaged slot gives nothing.
    return run(keystore, secret_slot::embeddedPassword());
}

//--------------------------------------------------------------------------------------------------
// static
FirstRun::Result FirstRun::run(const Keystore& keystore, const SecureString& router_password)
{
    const QString dir_path = Database::directoryPath();
    if (dir_path.isEmpty())
    {
        LOG(ERROR) << "No directory for the databases";
        return Result::FAILED;
    }

    // Any file of a database is a reason to leave the directory alone, a file of an odd name included.
    const QDir dir(dir_path);
    const QStringList files = dir.entryList({ QStringLiteral("*.db3") }, QDir::Files);

    if (!files.isEmpty())
    {
        // The only exception is the leftover of this very function, which holds nothing of the user.
        if (files.size() != 1 || !isUnfinished(dir.filePath(files.first())))
            return Result::NOT_NEEDED;

        LOG(WARNING) << "The database of an unfinished first start is removed";

        if (!removeDatabaseFiles(dir.filePath(files.first())))
        {
            LOG(ERROR) << "Unable to remove the database of an unfinished first start";
            return Result::FAILED;
        }
    }

    if (!keystoreWorks(keystore))
    {
        LOG(ERROR) << "The keystore of the system does not keep a key, the first start makes no database";
        return Result::KEYSTORE_UNAVAILABLE;
    }

    SecureString password = FirstRun::generatePassword();
    if (password.isEmpty())
    {
        LOG(ERROR) << "Unable to make the master password";
        return Result::FAILED;
    }

    const QString previous_default = Database::defaultId();
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);

    if (!Database::create(id))
    {
        LOG(ERROR) << "Unable to create the database of the first start";
        UserSettings().setDefaultDatabase(previous_default);
        return Result::FAILED;
    }

    const Result result = setUp(id, password, router_password, keystore);
    password.clear();

    if (result != Result::DONE)
    {
        // Made here, in a directory that held no database: nothing of the user's is lost.
        LOG(ERROR) << "The first start did not finish, the new database is removed";

        Database::select(QString());

        if (!removeDatabaseFiles(dir.filePath(id + QStringLiteral(".db3"))))
            LOG(ERROR) << "Unable to remove the new database, the next start removes it";

        UserSettings().setDefaultDatabase(previous_default);
        return result;
    }

    LOG(INFO) << "The database of the first start is made";
    return Result::DONE;
}
