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

#include "host/workers/update_worker.h"

#include <QSettings>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include <ctime>

#include "base/net/http_file_downloader.h"
#include "base/update/update_checker.h"
#include "base/update/update_client.h"
#include "base/update/update_installer.h"
#include "host/host_storage.h"
#include "host/system_settings.h"

// Test-only access to the worker: the timer and the slots are called from the test thread, and the
// four holders of an update in progress are read.
class UpdateWorkerTestPeer
{
public:
    static void timer(UpdateWorker& worker) { worker.onTimer(TimePoint()); }
    static void checkForUpdates(UpdateWorker& worker) { worker.checkForUpdates(); }

    static bool isIdle(const UpdateWorker& worker)
    {
        return !worker.update_checker_ && !worker.update_downloader_ && !worker.update_installer_ &&
               !worker.update_client_;
    }
};

namespace {

class HostUpdateWorkerTest : public testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_TRUE(temp_dir_.isValid());

        // The settings and the storage of the host live in the scope of the machine. Moving the
        // scopes into the temporary directory keeps the test off the real ones.
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, temp_dir_.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, temp_dir_.path());

        // Everything that used to start a check is on: the automatic check, the daily frequency,
        // the retry time in the past and the last check long ago.
        SystemSettings settings;
        settings.setAutoUpdateEnabled(true);
        settings.setUpdateCheckFrequency(1);

        HostStorage storage;
        storage.setLastUpdateCheck(1);
        storage.setUpdateRetryTime(1);
    }

    // The storage keeps the values set in SetUp(): no check was started, none was recorded.
    static void expectStorageUntouched()
    {
        HostStorage storage;
        EXPECT_EQ(storage.lastUpdateCheck(), 1);
        EXPECT_EQ(storage.updateRetryTime(), 1);
        EXPECT_TRUE(storage.updateCheckResult().isEmpty());
        EXPECT_TRUE(storage.updateInstallVersion().isEmpty());
    }

    QTemporaryDir temp_dir_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The worker is made and its timer fires: with the check on, the schedule due and the retry time
// passed, no check starts.
TEST_F(HostUpdateWorkerTest, TimerStartsNoCheck)
{
    UpdateWorker worker;
    EXPECT_TRUE(UpdateWorkerTestPeer::isIdle(worker));

    UpdateWorkerTestPeer::timer(worker);
    UpdateWorkerTestPeer::checkForUpdates(worker);

    EXPECT_TRUE(UpdateWorkerTestPeer::isIdle(worker));
    expectStorageUntouched();
}

//--------------------------------------------------------------------------------------------------
// The router asks for a check: not done, whatever the settings are.
TEST_F(HostUpdateWorkerTest, RouterRequestStartsNoCheck)
{
    UpdateWorker worker;

    worker.onCheckUpdates();

    EXPECT_TRUE(UpdateWorkerTestPeer::isIdle(worker));
    expectStorageUntouched();
}

//--------------------------------------------------------------------------------------------------
// The router offers a version: it is neither downloaded nor installed.
TEST_F(HostUpdateWorkerTest, UpdateFromRouterIsIgnored)
{
    UpdateWorker worker;

    worker.onUpdateFromRouter(QStringLiteral("router.example.test"), 8060, QByteArray(32, 'k'),
                              QVersionNumber(99, 0, 0), QStringLiteral("guid"));

    EXPECT_TRUE(UpdateWorkerTestPeer::isIdle(worker));
    expectStorageUntouched();
}

//--------------------------------------------------------------------------------------------------
// The settings of the updates are not touched by the worker.
TEST_F(HostUpdateWorkerTest, SettingsStayAsTheyAre)
{
    UpdateWorker worker;

    UpdateWorkerTestPeer::timer(worker);
    worker.onCheckUpdates();

    SystemSettings settings;
    EXPECT_TRUE(settings.isAutoUpdateEnabled());
    EXPECT_EQ(settings.updateCheckFrequency(), 1);
}
