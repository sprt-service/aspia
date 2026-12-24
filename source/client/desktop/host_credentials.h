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

// The credentials saved for the host in the address book, when the host is in it.
std::optional<std::pair<QString, SecureString>> stored(const HostConfig& host, Database& db = Database::instance());

// A host that gets the default: a usual one, by an address or a permanent ID. A portable (quick
// support) host and a temporary ID keep the one-time password and the usual dialog.
bool isDefaultAllowed(const HostConfig& host);

// Fills the user name and the password of |host| from |stored| (unless the command line gave them)
// and, only when the host has nothing at all, from the default with |embedded_password|. A user
// name or a password that is set alone is never completed by the default: the dialog gets it.
// Nothing is saved and the password is never logged.
Source resolve(HostConfig* host,
               const std::optional<std::pair<QString, SecureString>>& stored,
               const SecureString& embedded_password);

// The same with the credentials read from |db|.
Source apply(HostConfig* host, const SecureString& embedded_password, Database& db = Database::instance());

} // namespace host_credentials

#endif // CLIENT_DESKTOP_HOST_CREDENTIALS_H
