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

#ifndef CLIENT_COMMAND_LINE_H
#define CLIENT_COMMAND_LINE_H

// The rules of the command line of the client that connects to a host: the names of 3.x and the names of
// 2.7 are accepted together. The module depends on the standard library only (strings are UTF-8), so the
// rules are checked by unit tests without the GUI. main.cc declares the options of QCommandLineParser from
// |kCommandLineOptions| and passes what the user typed to resolveConnection().

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#ifndef QT_TRANSLATE_NOOP
// Marks the text for lupdate; the text itself is translated in main.cc.
#define QT_TRANSLATE_NOOP(context, text) text
#endif

struct CommandLineOptionSpec
{
    const char* name;
    // Empty for an option without a value.
    const char* value_name;
    const char* description;
};

extern const CommandLineOptionSpec kCommandLineOptions[];
extern const size_t kCommandLineOptionsCount;

// What the user typed. An option that is not set holds nothing; an option set to an empty string holds
// the empty string.
struct CommandLineValues
{
    std::optional<std::string> connect;
    std::optional<std::string> address;
    std::optional<std::string> port;
    std::optional<std::string> window_title;
    std::optional<std::string> name;
    std::optional<std::string> display_name;
    std::optional<std::string> session_type;
    std::optional<std::string> username;
    std::optional<std::string> password;
    bool password_stdin = false;

    std::optional<std::string> codec;
    std::optional<std::string> color_depth;
    std::optional<std::string> compress_ratio;
    std::optional<std::string> audio;
    std::optional<std::string> cursor_shape;
    std::optional<std::string> cursor_position;
    std::optional<std::string> clipboard;
    std::optional<std::string> desktop_effects;
    std::optional<std::string> desktop_wallpaper;
    std::optional<std::string> font_smoothing;
    std::optional<std::string> clear_clipboard;
    std::optional<std::string> lock_at_disconnect;
    std::optional<std::string> block_remote_input;

    std::optional<std::string> router_address;
    std::optional<std::string> router_port;
    std::optional<std::string> router_username;
    std::optional<std::string> router_password;
};

enum class CommandLineSessionType { DESKTOP, FILE_TRANSFER, SYSTEM_INFO, CHAT, TERMINAL };

enum class CommandLinePassword
{
    NOT_SET,
    PLAIN_ARGUMENT, // --password, visible to the other processes and to the history of the shell.
    STANDARD_INPUT // --password-stdin, read by the caller.
};

// The settings of the desktop session the command line changes; the rest is taken from the profile.
struct CommandLineDesktopOverrides
{
    std::optional<bool> audio;
    std::optional<bool> cursor_shape;
    std::optional<bool> cursor_position;
    std::optional<bool> clipboard;
    std::optional<bool> effects;
    std::optional<bool> wallpaper;
    std::optional<bool> lock_at_disconnect;
    std::optional<bool> block_input;

    bool isEmpty() const;
};

struct CommandLineConnection
{
    // The values were checked and the connection is requested; otherwise see |error|.
    bool valid = false;

    // The user did not ask to connect (no --connect and no --address), nothing else is filled.
    bool requested = false;

    // Text for the user. It never contains the values of the options, the passwords least of all.
    std::string error;
    std::vector<std::string> warnings;

    bool is_host_id = false;

    // The ID of the host, or the address of the host with the port; the port of the address wins over --port.
    std::string address;

    // Without --session-type the caller takes the session of the settings, as without --connect before.
    std::optional<CommandLineSessionType> session_type;

    // --session-type desktop-view of 2.7. The client has no view-only mode, so it is a warning.
    bool view_only_requested = false;

    std::string window_title;
    std::string display_name;
    std::string username;

    CommandLinePassword password_source = CommandLinePassword::NOT_SET;
    std::string password;

    // The credentials of the command line replace the saved ones of the address book.
    bool hasCredentials() const { return !username.empty() || password_source != CommandLinePassword::NOT_SET; }

    CommandLineDesktopOverrides desktop;
};

// Checks the typed values and decides what to connect to. Pure, no input and output.
CommandLineConnection resolveConnection(const CommandLineValues& values);

// Is the string the ID of a host: digits only, no zero, fits 64 bits (the same rule as isHostId()).
bool isCommandLineHostId(const std::string& text);

// Copy of the arguments where the values of --password and --router-password are replaced with ***,
// for the log. Understands --name value, --name=value, -name and /name.
std::vector<std::string> redactArguments(const std::vector<std::string>& arguments);

const char* commandLinePasswordWarning();

#endif // CLIENT_COMMAND_LINE_H
