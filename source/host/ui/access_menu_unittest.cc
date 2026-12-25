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

#include "host/ui/access_menu.h"

#include <gtest/gtest.h>

#include <memory>

namespace {

class AccessMenuTest : public testing::Test
{
protected:
    void SetUp() override
    {
        menu_action_ = std::make_unique<QAction>();

        for (int i = 0; i < 5; ++i)
        {
            auto action = std::make_unique<QAction>();
            action->setCheckable(true);
            action->setChecked(i % 2 == 0);
            actions_.append(action.release());
        }
    }

    void TearDown() override
    {
        qDeleteAll(actions_);
    }

    std::unique_ptr<QAction> menu_action_;
    QList<QAction*> actions_;
};

} // namespace

//--------------------------------------------------------------------------------------------------
// The menu and the five actions are disabled.
TEST_F(AccessMenuTest, MenuAndActionsAreDisabled)
{
    ASSERT_TRUE(menu_action_->isEnabled());

    lockAccessMenu(menu_action_.get(), actions_);

    EXPECT_FALSE(menu_action_->isEnabled());
    ASSERT_EQ(actions_.size(), 5);
    for (const QAction* action : actions_)
        EXPECT_FALSE(action->isEnabled());
}

//--------------------------------------------------------------------------------------------------
// The state of the one-time sessions shown in the menu stays as it was.
TEST_F(AccessMenuTest, CheckedStateIsKept)
{
    lockAccessMenu(menu_action_.get(), actions_);

    for (int i = 0; i < actions_.size(); ++i)
        EXPECT_EQ(actions_[i]->isChecked(), i % 2 == 0);
}

//--------------------------------------------------------------------------------------------------
// A new state of the sessions applied to the checked state does not enable the menu again.
TEST_F(AccessMenuTest, ChangeOfCheckedStateDoesNotEnable)
{
    lockAccessMenu(menu_action_.get(), actions_);

    for (QAction* action : actions_)
        action->setChecked(!action->isChecked());

    EXPECT_FALSE(menu_action_->isEnabled());
    for (const QAction* action : actions_)
        EXPECT_FALSE(action->isEnabled());
}

//--------------------------------------------------------------------------------------------------
// Missing items are skipped.
TEST_F(AccessMenuTest, NullItemsAreSkipped)
{
    lockAccessMenu(nullptr, QList<QAction*>{ nullptr });
    lockAccessMenu(menu_action_.get(), {});

    EXPECT_FALSE(menu_action_->isEnabled());
}
