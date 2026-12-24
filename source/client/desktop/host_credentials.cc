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
std::optional<std::pair<QString, SecureString>> stored(const HostConfig& host, Database& db)
{
    if (!host.hasPermanentId())
        return std::nullopt;

    return host.entryId() > 0 ?
        LocalHostStore(db).credentials(host.entryId()) :
        RouterHostStore(db).credentials(stringToHostId(host.address()));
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
               const std::optional<std::pair<QString, SecureString>>& stored,
               const SecureString& embedded_password)
{
    CHECK(host);

    // The credentials of the command line win over the saved ones.
    if (!host->hasExplicitCredentials() && stored.has_value())
    {
        LOG(INFO) << "Using stored credentials of host" << host->address();
        host->setUsername(stored->first);
        host->setPassword(stored->second);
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

    std::optional<std::pair<QString, SecureString>> saved;
    if (!host->hasExplicitCredentials())
        saved = stored(*host, db);

    return resolve(host, saved, embedded_password);
}

} // namespace host_credentials
