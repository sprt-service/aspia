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

#include "base/logging.h"
#include "base/peer/host_id.h"
#include "client/storage/local_host_store.h"
#include "client/storage/router_host_store.h"

namespace host_credentials {

const char16_t kDefaultUserName[] = u"sprt";

//--------------------------------------------------------------------------------------------------
StoredCredentials stored(const HostConfig& host, Database& db)
{
    StoredCredentials result;
    if (!host.hasPermanentId())
        return result;

    std::pair<QString, SecureString> credentials;
    const Database::FindResult found = host.entryId() > 0 ?
        LocalHostStore(db).readCredentials(host.entryId(), &credentials) :
        RouterHostStore(db).readCredentials(stringToHostId(host.address()), &credentials);

    switch (found)
    {
        case Database::FindResult::FOUND:
            result.state = StoredState::FOUND;
            result.username = credentials.first;
            result.password = credentials.second;
            break;

        case Database::FindResult::NOT_FOUND:
            result.state = StoredState::NONE;
            break;

        default:
            // UNREADABLE or FAILED: the record exists or may exist, so it is not treated as empty.
            LOG(ERROR) << "Unable to read the stored credentials of host" << host.address();
            result.state = StoredState::UNREADABLE;
            break;
    }

    return result;
}

//--------------------------------------------------------------------------------------------------
bool isDefaultAllowed(const HostConfig& host)
{
    if (host.isPortable() || host.address().isEmpty())
        return false;

    return !isHostId(host.address()) || !isTempHostId(stringToHostId(host.address()));
}

//--------------------------------------------------------------------------------------------------
Source resolve(HostConfig* host,
               const StoredCredentials& stored,
               const SecureString& embedded_password)
{
    CHECK(host);

    // The credentials of the command line win over the saved ones.
    if (!host->hasExplicitCredentials())
    {
        // The default is not put over a record that did not read: the user is asked instead.
        if (stored.state == StoredState::UNREADABLE)
        {
            LOG(ERROR) << "Stored credentials of host" << host->address() << "are unreadable";
            return Source::DIALOG;
        }

        if (stored.state == StoredState::FOUND)
        {
            // A record with only a user name or only a password is not what the user chose to
            // save: for the default it counts as missing, when the default can be used at all.
            if (stored.username.isEmpty() != stored.password.isEmpty() &&
                isDefaultAllowed(*host) && !embedded_password.isEmpty())
            {
                LOG(INFO) << "Stored credentials of host" << host->address()
                          << "are incomplete, using default credentials";
                host->setUsername(QString::fromUtf16(kDefaultUserName));
                host->setPassword(embedded_password);
                return Source::DEFAULT;
            }

            LOG(INFO) << "Using stored credentials of host" << host->address();
            host->setUsername(stored.username);
            host->setPassword(stored.password);
        }
    }

    const bool has_username = !host->username().isEmpty();
    const bool has_password = !host->password().isEmpty();

    if (has_username && has_password)
        return host->hasExplicitCredentials() ? Source::EXPLICIT : Source::STORED;

    // A part of the credentials is somebody's choice: the default does not complete or replace it.
    if (has_username || has_password || host->hasExplicitCredentials())
        return Source::DIALOG;

    if (!isDefaultAllowed(*host) || embedded_password.isEmpty())
        return Source::DIALOG;

    LOG(INFO) << "Using default credentials for host" << host->address();
    host->setUsername(QString::fromUtf16(kDefaultUserName));
    host->setPassword(embedded_password);
    return Source::DEFAULT;
}

//--------------------------------------------------------------------------------------------------
Source apply(HostConfig* host, const SecureString& embedded_password, Database& db)
{
    CHECK(host);

    StoredCredentials saved;
    if (!host->hasExplicitCredentials())
        saved = stored(*host, db);

    return resolve(host, saved, embedded_password);
}

//--------------------------------------------------------------------------------------------------
bool prepareAskAgain(HostConfig* host, Database& db)
{
    CHECK(host);

    // The credentials of the command line are not the saved ones: when they are wrong, the user is asked.
    // A saved record that cannot be read is not a saved user name: the dialog asks in that case too.
    if (!host->hasExplicitCredentials())
    {
        const StoredCredentials saved = stored(*host, db);
        // An incomplete record counts as missing (see resolve()), so it is not a saved user name.
        if (saved.state == StoredState::FOUND && !saved.username.isEmpty() && !saved.password.isEmpty())
            return false;
    }

    if (host->username().startsWith(u'#'))
        host->setUsername(QString());
    host->setPassword(SecureString());
    return true;
}

} // namespace host_credentials
