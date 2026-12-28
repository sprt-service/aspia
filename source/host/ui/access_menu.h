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

#ifndef HOST_UI_ACCESS_MENU_H
#define HOST_UI_ACCESS_MENU_H

#include <QList>

// The \"Access\" menu of the host window is read-only: the menu and its actions are disabled, and the
// checked state of the actions (the one from the one-time sessions) is not touched.
// Template over the action type (QAction in the window, a light stub in the unit tests): the unit
// tests run on QCoreApplication, where QAction cannot be created.
template <typename MenuAction, typename Action>
inline void lockAccessMenu(MenuAction* menu_action, const QList<Action*>& actions)
{
    if (menu_action)
        menu_action->setEnabled(false);

    for (Action* action : actions)
    {
        if (action)
            action->setEnabled(false);
    }
}

#endif // HOST_UI_ACCESS_MENU_H
