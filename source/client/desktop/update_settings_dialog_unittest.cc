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

#include "client/desktop/update_settings_dialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include "client/storage/system_settings.h"

namespace {

class UpdateSettingsDialogTest : public testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_TRUE(dir_.isValid());

        file_path_ = dir_.filePath("client.ini");
        SystemSettings::setFilePathForTests(file_path_);

        // The file of an earlier run: the check is on.
        QSettings file(file_path_, QSettings::IniFormat);
        file.setValue("update/check_updates", true);
        file.setValue("update/address", "https://updates.example.test");
        file.setValue("update/channel", "beta");
        file.sync();
        ASSERT_EQ(file.status(), QSettings::NoError);
    }

    void TearDown() override
    {
        SystemSettings::setFilePathForTests(QString());
    }

    QTemporaryDir dir_;
    QString file_path_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The setting saved as enabled is shown as a cleared box that cannot be changed. The server and the
// channel are shown as they were saved.
TEST_F(UpdateSettingsDialogTest, CheckBoxIsClearedAndLockedWhateverWasSaved)
{
    UpdateSettingsDialog dialog;
    dialog.show();

    auto* check = dialog.findChild<QCheckBox*>(QStringLiteral("checkbox_check_updates"));
    auto* server = dialog.findChild<QLineEdit*>(QStringLiteral("edit_server"));
    auto* channel = dialog.findChild<QComboBox*>(QStringLiteral("combobox_channel"));
    ASSERT_TRUE(check);
    ASSERT_TRUE(server);
    ASSERT_TRUE(channel);

    EXPECT_FALSE(check->isChecked());
    EXPECT_FALSE(check->isEnabled());

    EXPECT_EQ(server->text(), QString("https://updates.example.test"));
    EXPECT_EQ(channel->currentData().toString(), QString("beta"));
}

//--------------------------------------------------------------------------------------------------
// Ok saves the server and the channel; the check stays off and the file is not given a new value
// for it.
TEST_F(UpdateSettingsDialogTest, OkSavesServerAndChannelWithoutEnablingTheCheck)
{
    UpdateSettingsDialog dialog;
    dialog.show();

    auto* server = dialog.findChild<QLineEdit*>(QStringLiteral("edit_server"));
    auto* buttons = dialog.findChild<QDialogButtonBox*>(QStringLiteral("buttonbox"));
    ASSERT_TRUE(server);
    ASSERT_TRUE(buttons);

    server->setText("https://mirror.example.test");

    QPushButton* ok = buttons->button(QDialogButtonBox::Ok);
    ASSERT_TRUE(ok);
    ok->click();

    EXPECT_EQ(dialog.result(), QDialog::Accepted);

    SystemSettings settings;
    EXPECT_FALSE(settings.isCheckUpdatesEnabled());
    EXPECT_EQ(settings.updateServer(), QString("https://mirror.example.test"));
    EXPECT_EQ(settings.updateChannel(), QString("beta"));

    QSettings file(file_path_, QSettings::IniFormat);
    EXPECT_TRUE(file.value("update/check_updates").toBool());
}
