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

#ifndef CLIENT_DESKTOP_HOST_CREDENTIALS_H
#define CLIENT_DESKTOP_HOST_CREDENTIALS_H

#include <QString>

#include <optional>
#include <utility>

#include "base/crypto/secure_string.h"
#include "client/config.h"
#include "client/storage/database.h"

// Where the user name and the password of a connection to a host come from. The order is fixed:
// the command line, then the credentials saved for the host, then the default of the company that
// the build leaves in the secret slot (see client/storage/SECRET_SLOT.md), then the dialog.
namespace host_credentials {

// The user name that goes with the password of the slot.
extern const char16_t kDefaultUserName[];

enum class Source
{
    EXPLICIT, // Both come from the command line.
    STORED,   // Both are saved for the host.
    DEFAULT,  // The default of the company: the user name above and the password of the slot.
    DIALOG    // Something is missing: the user has to be asked.
};

// What the address book holds for a host. A missing record is not the same as one that could not
// be read: only NONE lets the default in, UNREADABLE sends the user to the dialog.
enum class StoredState
{
    NONE,       // No such host or no record of it: the default may be used.
    FOUND,      // The record was read. The user name and the password may be empty.
    UNREADABLE  // The host or its credentials did not read: nothing is known, the dialog asks.
};

struct StoredCredentials
{
    StoredState state = StoredState::NONE;
    QString username;
    SecureString password;
};

// The credentials saved for the host in the address book, when the host is in it.
StoredCredentials stored(const HostConfig& host, Database& db = Database::instance());

// A host that gets the default: a usual one, by an address or a permanent ID. A portable (quick
// support) host and a temporary ID keep the one-time password and the usual dialog.
bool isDefaultAllowed(const HostConfig& host);

// Fills the user name and the password of |host| from |stored| (unless the command line gave them)
// and, when the host has nothing at all, from the default with |embedded_password|. A saved record
// with only a user name or only a password counts as missing: the default replaces it, when the
// host allows the default and the slot is valid; otherwise the dialog gets the part that is set.
// A user name or a password of the command line that is set alone is never completed by the
// default: the dialog gets it.
// A record that did not read gives the dialog too, and the default is not put in its place.
// Nothing is saved and the password is never logged.
Source resolve(HostConfig* host,
               const StoredCredentials& stored,
               const SecureString& embedded_password);

// The same with the credentials read from |db|.
Source apply(HostConfig* host, const SecureString& embedded_password, Database& db = Database::instance());

// The decision of the window after the host refused the credentials: whether the user is asked
// again. Returns false when the host has a complete saved record (it is changed in the host editor,
// not in the dialog); an incomplete record counts as missing. Returns true otherwise: the credentials of the command line, a record that is
// missing and a record that did not read all go to the dialog, and the default of the company is
// never tried again. Then the user name of a connection by ID (#...) and the password of |host|
// are cleared, so the dialog gets neither the refused password nor a default. Nothing is saved
// and the password is never logged.
bool prepareAskAgain(HostConfig* host, Database& db = Database::instance());

} // namespace host_credentials

#endif // CLIENT_DESKTOP_HOST_CREDENTIALS_H
