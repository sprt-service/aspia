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

#include "common/desktop/password_edit.h"

#include <QAction>
#include <QClipboard>
#include <QGuiApplication>
#include <QMenu>
#include <QTest>

#include <gtest/gtest.h>

#include <memory>

#include "base/crypto/secure_string.h"

// The field of the router password in the settings is a PasswordEdit that has the eye button turned
// off (SettingsTab calls setShowPasswordButtonVisible(false) for it). SettingsTab itself needs the
// GuiApplication, which the test binary does not create, so these tests hold the widget to what the
// field relies on: no way to show the text, no way to take it out, and still editable. The values
// below are made up for the tests.
namespace {

const char kText[] = "test-value-123";
const char kSentinel[] = "clipboard-sentinel";

QString rawText(const PasswordEdit& edit)
{
    return static_cast<const QLineEdit&>(edit).text();
}

} // namespace

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, NoButtonUnlessAskedFor)
{
    PasswordEdit edit;

    EXPECT_TRUE(edit.actions().isEmpty());
    EXPECT_EQ(edit.echoMode(), QLineEdit::Password);
    EXPECT_FALSE(edit.isShowPassword());
}

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, ButtonSwitchedOffStaysOff)
{
    PasswordEdit edit;
    edit.setShowPasswordButtonVisible(false);

    EXPECT_TRUE(edit.actions().isEmpty());
    EXPECT_EQ(edit.echoMode(), QLineEdit::Password);

    // The same state after the button was there and was taken away.
    edit.setShowPasswordButtonVisible(true);
    EXPECT_EQ(edit.actions().size(), 1);
    edit.setShowPasswordButtonVisible(false);

    EXPECT_TRUE(edit.actions().isEmpty());
    EXPECT_EQ(edit.echoMode(), QLineEdit::Password);
}

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, LoadedPasswordIsHiddenAndKeepsItsLength)
{
    PasswordEdit edit;
    edit.setPassword(SecureString(QString(kText)));

    EXPECT_EQ(edit.echoMode(), QLineEdit::Password);
    EXPECT_EQ(edit.password().toString(), QString(kText));
    EXPECT_EQ(edit.displayText().size(), static_cast<qsizetype>(sizeof(kText) - 1));
    EXPECT_FALSE(edit.displayText().contains(QString(kText)));
}

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, CopyAndCutGiveNothing)
{
    PasswordEdit edit;
    edit.setPassword(SecureString(QString(kText)));
    edit.selectAll();

    QClipboard* clipboard = QGuiApplication::clipboard();

    // Copy through the method.
    clipboard->setText(kSentinel);
    edit.copy();
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    // Copy through Ctrl+C and Ctrl+Insert.
    QTest::keyClick(&edit, Qt::Key_C, Qt::ControlModifier);
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    QTest::keyClick(&edit, Qt::Key_Insert, Qt::ControlModifier);
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    // Cut takes nothing to the clipboard. Qt deletes the selected text in the password mode, so
    // the field may be left empty, but the text never gets out.
    edit.cut();
    EXPECT_EQ(clipboard->text(), QString(kSentinel));

    edit.setPassword(SecureString(QString(kText)));
    edit.selectAll();
    QTest::keyClick(&edit, Qt::Key_X, Qt::ControlModifier);
    EXPECT_EQ(clipboard->text(), QString(kSentinel));
}

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, ContextMenuCannotCopyOrCut)
{
    PasswordEdit edit;
    edit.setPassword(SecureString(QString(kText)));
    edit.selectAll();

    std::unique_ptr<QMenu> menu(edit.createStandardContextMenu());
    ASSERT_TRUE(menu);

    for (const QAction* action : menu->actions())
    {
        const QString text = action->text();

        if (text.contains("Copy") || text.contains("Cut"))
            EXPECT_FALSE(action->isEnabled()) << text.toStdString();
    }
}

//--------------------------------------------------------------------------------------------------
TEST(PasswordEditTest, StaysEditable)
{
    PasswordEdit edit;
    edit.setPassword(SecureString(QString(kText)));

    EXPECT_FALSE(edit.isReadOnly());
    EXPECT_TRUE(edit.isEnabled());

    // The old value is replaced by typing.
    edit.selectAll();
    QTest::keyClicks(&edit, "new-value");

    EXPECT_EQ(edit.password().toString(), QString("new-value"));
    EXPECT_EQ(edit.echoMode(), QLineEdit::Password);

    // And a character can be removed.
    QTest::keyClick(&edit, Qt::Key_Backspace);
    EXPECT_EQ(edit.password().toString(), QString("new-valu"));

    // Cleared the usual way.
    edit.clear();
    EXPECT_TRUE(rawText(edit).isEmpty());
}
