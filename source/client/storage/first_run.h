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

#ifndef CLIENT_STORAGE_FIRST_RUN_H
#define CLIENT_STORAGE_FIRST_RUN_H

#include <QByteArray>
#include <QString>

#include <functional>

#include "base/crypto/secure_string.h"

// The first start of the client on a computer that has no database: makes the database "Database #1"
// that is opened without a question, and the router that every device of the company uses, so that
// the user has only the password of the router left to enter.
//
// What is done only when there is no database file at all (a database that exists is never touched,
// whatever it holds and whichever one is the default):
//  - a database with a new identifier, made the default one;
//  - a master password of random characters, which no one sees and nothing logs. The database is
//    opened with the key that the keystore of the system (DPAPI of Windows) keeps for the current
//    user, so the password can not be recovered without the keystore;
//  - the router: address, user name, "Manager", enabled, no synchronization. The password of the router
//    is the one that a tool wrote into the secret slot of the image after the build (secret_slot.h). A
//    slot that is empty or damaged gives no password, and the router waits for the user to enter it.
//
// The database is made so that it is never left unreachable: the keystore is checked before anything
// is created, the key kept by the keystore is read back and tried on the database before the work is
// declared done, and a database that did not get that far is removed together with the work.
class FirstRun
{
public:
    enum class Result
    {
        // There is a database already. Nothing is changed.
        NOT_NEEDED,

        // The database is made and opens by itself.
        DONE,

        // The keystore of the system did not keep the key. Nothing is created, the user can make a
        // database with a password of their own.
        KEYSTORE_UNAVAILABLE,

        // Any other failure. Whatever was created is removed.
        FAILED
    };

    static constexpr char kDatabaseName[] = "Database #1";
    static constexpr char kRouterAddress[] = "asp.sprt-service.ru";
    static constexpr char kRouterUserName[] = "sprt";
    static constexpr int kPasswordLength = 32;

    // Where the key is kept. The default is the keystore of the system (OSCrypt).
    struct Keystore
    {
        std::function<bool(const QByteArray& plaintext, QByteArray* ciphertext)> encrypt;
        std::function<bool(const QByteArray& ciphertext, QByteArray* plaintext)> decrypt;

        static Keystore system();
    };

    // The master password of the database: kPasswordLength random characters (letters and digits)
    // from the cryptographic generator that satisfy MasterPassword::isSafePassword(). Empty when the
    // generator fails. Public for the tests; the password is not shown or logged by anything.
    static SecureString generatePassword();

    // Makes the database when there is none. The password of the router is taken from the secret slot
    // of this image.
    static Result run();
    static Result run(const Keystore& keystore);

    // The same with the password of the router given by the caller (the tests, which never use the
    // real one). An empty password leaves the router without it.
    static Result run(const Keystore& keystore, const SecureString& router_password);

    // A database of an earlier first start that stopped before it was finished is not a database
    // the user can open. Tells whether the file at |file_path| is such one.
    static bool isUnfinished(const QString& file_path);

private:
    FirstRun() = delete;
    ~FirstRun() = delete;
};

#endif // CLIENT_STORAGE_FIRST_RUN_H
