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

#include "client/workers/update_worker.h"

#include <QSettings>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include "base/crypto/data_cryptor.h"
#include "base/crypto/random.h"
#include "base/crypto/secure_string.h"
#include "base/update/update_checker.h"
#include "client/router/router_test_fixture.h"
#include "client/storage/database.h"
#include "client/storage/system_settings.h"

// Test-only access to the start of the worker: onPrepare() is where the check is made ready.
class UpdateWorkerTestPeer
{
public:
    static void prepare(UpdateWorker& worker) { worker.onPrepare(); }
    static void start(UpdateWorker& worker) { worker.onStart(); }
    static bool hasChecker(const UpdateWorker& worker) { return worker.update_checker_.get() != nullptr; }
};

namespace {

class UpdateWorkerTest : public testing::Test
{
protected:
    void SetUp() override
    {
        DataCryptor::instance().setKey(SecureByteArray(Random::byteArray(32)));

        ASSERT_TRUE(dir_.isValid());

        // The database is readable, so the proxy is no reason for the check to be skipped: only the
        // setting decides.
        DatabaseTestPeer::setFilePath(dir_.filePath("client.db3"));
        ASSERT_TRUE(Database::instance().isValid());

        SystemSettings::setFilePathForTests(dir_.filePath("system.ini"));
    }

    void TearDown() override
    {
        SystemSettings::setFilePathForTests(QString());
    }

    QTemporaryDir dir_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The setting saved by an earlier run says the check is on. The worker starts and makes no check:
// the checker is not even created.
TEST_F(UpdateWorkerTest, NoCheckOnStartWhenEarlierSettingIsOn)
{
    {
        QSettings file(dir_.filePath("system.ini"), QSettings::IniFormat);
        file.setValue("update/check_updates", true);
        file.setValue("update/address", "https://updates.example.test");
        file.setValue("update/channel", "stable");
        file.sync();
        ASSERT_EQ(file.status(), QSettings::NoError);
    }

    UpdateWorker worker;
    UpdateWorkerTestPeer::prepare(worker);
    EXPECT_FALSE(UpdateWorkerTestPeer::hasChecker(worker));

    UpdateWorkerTestPeer::start(worker);
    EXPECT_FALSE(UpdateWorkerTestPeer::hasChecker(worker));
}

//--------------------------------------------------------------------------------------------------
// A new installation with no file at all: the same.
TEST_F(UpdateWorkerTest, NoCheckOnStartWithDefaultSettings)
{
    UpdateWorker worker;
    UpdateWorkerTestPeer::prepare(worker);
    EXPECT_FALSE(UpdateWorkerTestPeer::hasChecker(worker));

    UpdateWorkerTestPeer::start(worker);
    EXPECT_FALSE(UpdateWorkerTestPeer::hasChecker(worker));
}
