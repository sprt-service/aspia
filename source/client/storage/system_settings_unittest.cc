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

#include "client/storage/system_settings.h"

#include <QSettings>
#include <QTemporaryDir>

#include <gtest/gtest.h>

namespace {

class SystemSettingsTest : public testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_TRUE(dir_.isValid());

        file_path_ = dir_.filePath("client.ini");
        SystemSettings::setFilePathForTests(file_path_);
    }

    void TearDown() override
    {
        SystemSettings::setFilePathForTests(QString());
    }

    // The file of an earlier run: the check is on, with a server and a channel of its own.
    void writeOldFile()
    {
        QSettings file(file_path_, QSettings::IniFormat);
        file.setValue("update/check_updates", true);
        file.setValue("update/address", "https://updates.example.test");
        file.setValue("update/channel", "beta");
        file.sync();
        ASSERT_EQ(file.status(), QSettings::NoError);
    }

    QTemporaryDir dir_;
    QString file_path_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The check was saved as enabled by an earlier run and the file has no other trace: the answer is
// still no, and the server and the channel are what they were.
TEST_F(SystemSettingsTest, SavedEnabledCheckStaysOff)
{
    writeOldFile();

    SystemSettings settings;
    EXPECT_FALSE(settings.isCheckUpdatesEnabled());
    EXPECT_EQ(settings.updateServer(), QString("https://updates.example.test"));
    EXPECT_EQ(settings.updateChannel(), QString("beta"));
}

//--------------------------------------------------------------------------------------------------
// A new file has the check off as well, and asking to enable it changes nothing.
TEST_F(SystemSettingsTest, NewFileAndEnableRequestKeepTheCheckOff)
{
    SystemSettings settings;
    EXPECT_FALSE(settings.isCheckUpdatesEnabled());

    settings.setCheckUpdatesEnabled(true);
    EXPECT_FALSE(settings.isCheckUpdatesEnabled());
}

//--------------------------------------------------------------------------------------------------
// Saving the server and the channel leaves the file with the value the earlier run wrote.
TEST_F(SystemSettingsTest, ServerAndChannelAreSavedTheFlagIsNotTouched)
{
    writeOldFile();

    {
        SystemSettings settings;
        settings.setUpdateServer("https://mirror.example.test");
        settings.setUpdateChannel("alpha");
        ASSERT_TRUE(settings.sync());
    }

    SystemSettings settings;
    EXPECT_FALSE(settings.isCheckUpdatesEnabled());
    EXPECT_EQ(settings.updateServer(), QString("https://mirror.example.test"));
    EXPECT_EQ(settings.updateChannel(), QString("alpha"));

    QSettings file(file_path_, QSettings::IniFormat);
    EXPECT_TRUE(file.value("update/check_updates").toBool());
}
