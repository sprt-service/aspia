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

#include "client/desktop/management/local_host_dialog.h"

#include <QAction>
#include <QClipboard>
#include <QGuiApplication>
#include <QLineEdit>
#include <QTemporaryDir>
#include <QTest>

#include <gtest/gtest.h>

#include "base/crypto/data_cryptor.h"
#include "base/crypto/random.h"
#include "base/crypto/secure_string.h"
#include "client/router/router_test_fixture.h"
#include "client/storage/database.h"
#include "common/desktop/password_edit.h"

class LocalHostDialogTestPeer
{
public:
    // The generated ui_*.h is not visible to the test target, so the field is found by its name.
    static PasswordEdit* passwordField(LocalHostDialog& dialog)
    {
        return dialog.findChild<PasswordEdit*>(QStringLiteral("edit_password"));
    }
};

namespace {

// The dialog reads and writes the database of the test thread, as the router host dialog does.
class LocalHostDialogTest : public testing::Test
{
protected:
    void SetUp() override
    {
        DataCryptor::instance().setKey(SecureByteArray(Random::byteArray(32)));

        ASSERT_TRUE(dir_.isValid());

        file_path_ = dir_.filePath("client.db3");
        DatabaseTestPeer::setFilePath(file_path_);
        ASSERT_TRUE(Database::instance().isValid());
    }

    QTemporaryDir dir_;
    QString file_path_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The password of a local host is shown in the form as dots and is never shown back: no eye button,
// the field stays in the password echo mode, and copy, cut and drag give nothing. The value below is
// made up for the test.
TEST_F(LocalHostDialogTest, HostPasswordHasNoButtonAndCannotBeTakenOut)
{
    const char kText[] = "test-value-123";
    const char kSentinel[] = "clipboard-sentinel";

    LocalHostDialog dialog(-1, 0, nullptr);
    PasswordEdit* field = LocalHostDialogTestPeer::passwordField(dialog);
    ASSERT_TRUE(field);

    EXPECT_TRUE(field->actions().isEmpty());
    EXPECT_EQ(field->echoMode(), QLineEdit::Password);
    EXPECT_FALSE(field->isShowPassword());

    field->setPassword(SecureString(QString(kText)));
    field->selectAll();
    EXPECT_EQ(field->echoMode(), QLineEdit::Password);
    EXPECT_FALSE(field->displayText().contains(QString(kText)));

    QClipboard* clipboard = QGuiApplication::clipboard();
    clipboard->setText(kSentinel);

    field->copy();
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    QTest::keyClick(field, Qt::Key_C, Qt::ControlModifier);
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    field->cut();
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    // Still editable: typing replaces the value.
    field->setPassword(SecureString(QString(kText)));
    field->selectAll();
    QTest::keyClicks(field, "new-value");
    EXPECT_EQ(field->password().toString(), QString("new-value"));
}
