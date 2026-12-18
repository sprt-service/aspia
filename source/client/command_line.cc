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

#include "client/command_line.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <limits>

// The names of 3.x come first, then the names of 2.7. Every name of 2.7 stays, so the old scripts work.
const CommandLineOptionSpec kCommandLineOptions[] =
{
    { "select-database", "", QT_TRANSLATE_NOOP("Client", "Show the database selection dialog.") },
    { "connect", "host",
      QT_TRANSLATE_NOOP("Client", "Connect to the host with the specified router ID or address.") },
    { "address", "host",
      QT_TRANSLATE_NOOP("Client", "Router ID or address of the host (the name of Aspia 2.7, the same as --connect).") },
    { "port", "port",
      QT_TRANSLATE_NOOP("Client", "Port of the host for the connection by address, 8050 by default. The port of "
                                  "the address, if any, wins.") },
    { "session-type", "type",
      QT_TRANSLATE_NOOP("Client", "Session type: desktop, file_transfer, system_info, chat or terminal. The names of "
                                  "Aspia 2.7 are accepted too: desktop-manage, desktop-view, file-transfer, "
                                  "system-info, text-chat.") },
    { "window-title", "title",
      QT_TRANSLATE_NOOP("Client", "Host name shown in the titles of the session windows.") },
    { "name", "name",
      QT_TRANSLATE_NOOP("Client", "Host name shown in the titles of the session windows (the name of Aspia 2.7, the "
                                  "same as --window-title).") },
    { "username", "name",
      QT_TRANSLATE_NOOP("Client", "User name for the connection to the host, by address or by ID. It replaces the "
                                  "saved credentials.") },
    { "password", "password",
      QT_TRANSLATE_NOOP("Client", "Password for the connection to the host (the option of Aspia 2.7). WARNING: the "
                                  "other processes of the computer and the history of the shell can see it; prefer "
                                  "--password-stdin.") },
    { "password-stdin", "",
      QT_TRANSLATE_NOOP("Client", "Read the password for the connection to the host from the standard input.") },
    { "display-name", "name", QT_TRANSLATE_NOOP("Client", "Name shown to the host when connecting to it.") },

    { "codec", "codec",
      QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: vp8, vp9 or zstd.") },
    { "color-depth", "depth",
      QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: 3, 6, 8, 16 or 32.") },
    { "compress-ratio", "ratio",
      QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: 1-22.") },
    { "audio", "0|1", QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the audio of the desktop session.") },
    { "cursor-shape", "0|1",
      QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the cursor shape of the desktop session.") },
    { "cursor-position", "0|1",
      QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the cursor position of the desktop session.") },
    { "clipboard", "0|1",
      QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the clipboard of the desktop session.") },
    { "desktop-effects", "0|1",
      QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the desktop effects of the host.") },
    { "desktop-wallpaper", "0|1",
      QT_TRANSLATE_NOOP("Client", "Enable (1) or disable (0) the wallpaper of the host.") },
    { "font-smoothing", "0|1", QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: 0 or 1.") },
    { "clear-clipboard", "0|1", QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: 0 or 1.") },
    { "lock-at-disconnect", "0|1",
      QT_TRANSLATE_NOOP("Client", "Lock (1) or do not lock (0) the host at the end of the desktop session.") },
    { "block-remote-input", "0|1",
      QT_TRANSLATE_NOOP("Client", "Block (1) or do not block (0) the input on the host during the desktop session.") },

    { "router-address", "address",
      QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored: the router is taken from the address "
                                  "book.") },
    { "router-port", "port", QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored.") },
    { "router-username", "name", QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored.") },
    { "router-password", "password", QT_TRANSLATE_NOOP("Client", "Aspia 2.7 option, accepted and ignored.") }
};

const size_t kCommandLineOptionsCount = sizeof(kCommandLineOptions) / sizeof(kCommandLineOptions[0]);

namespace {

//--------------------------------------------------------------------------------------------------
bool allDigits(const std::string& text)
{
    return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

//--------------------------------------------------------------------------------------------------
// Digits only, in [min, max].
bool parseNumber(const std::string& text, unsigned long long min, unsigned long long max, unsigned long long* out)
{
    if (!allDigits(text))
        return false;

    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0' || value < min || value > max)
        return false;

    *out = value;
    return true;
}

//--------------------------------------------------------------------------------------------------
// The address already has a port: "host:port" or "[ipv6]:port". The address with several colons and
// without brackets is an IPv6 address without the port.
bool hasExplicitPort(const std::string& address)
{
    if (!address.empty() && address.front() == '[')
    {
        const size_t close = address.find(']');
        return close != std::string::npos && close + 1 < address.size() && address[close + 1] == ':';
    }

    return std::count(address.begin(), address.end(), ':') == 1;
}

//--------------------------------------------------------------------------------------------------
std::string addPort(const std::string& address, unsigned long long port)
{
    const bool bare_ipv6 = std::count(address.begin(), address.end(), ':') >= 2 && address.front() != '[';
    return (bare_ipv6 ? "[" + address + "]" : address) + ":" + std::to_string(port);
}

//--------------------------------------------------------------------------------------------------
bool parseFlag(const std::optional<std::string>& value, std::optional<bool>* out)
{
    if (!value.has_value())
        return true;

    if (*value == "1")
    {
        *out = true;
        return true;
    }

    if (*value == "0")
    {
        *out = false;
        return true;
    }

    return false;
}

//--------------------------------------------------------------------------------------------------
void fail(CommandLineConnection* result, std::string error)
{
    result->valid = false;
    result->error = std::move(error);
}

//--------------------------------------------------------------------------------------------------
// The name without the dashes (or the slash) before it and without "=value". Empty for a value.
std::string optionName(const std::string& argument, bool* has_value)
{
    *has_value = false;

    size_t start = 0;
    if (!argument.empty() && argument[0] == '/')
        start = 1;
    else if (argument.rfind("--", 0) == 0)
        start = 2;
    else if (!argument.empty() && argument[0] == '-')
        start = 1;
    else
        return std::string();

    const size_t equals = argument.find('=', start);
    if (equals == std::string::npos)
        return argument.substr(start);

    *has_value = true;
    return argument.substr(start, equals - start);
}

} // namespace

//--------------------------------------------------------------------------------------------------
bool CommandLineDesktopOverrides::isEmpty() const
{
    return !audio && !cursor_shape && !cursor_position && !clipboard && !effects && !wallpaper &&
           !lock_at_disconnect && !block_input;
}

//--------------------------------------------------------------------------------------------------
bool isCommandLineHostId(const std::string& text)
{
    unsigned long long value = 0;
    return parseNumber(text, 1, std::numeric_limits<unsigned long long>::max(), &value);
}

//--------------------------------------------------------------------------------------------------
const char* commandLinePasswordWarning()
{
    return "The password in the command line (--password) is visible to the other processes of the computer and "
           "stays in the history of the shell. Use --password-stdin instead.";
}

//--------------------------------------------------------------------------------------------------
CommandLineConnection resolveConnection(const CommandLineValues& values)
{
    CommandLineConnection result;

    if (values.connect.has_value() && values.address.has_value())
    {
        fail(&result, "Options --connect and --address cannot be used together: the host is ambiguous.");
        return result;
    }

    if (values.password.has_value() && values.password_stdin)
    {
        fail(&result, "Options --password and --password-stdin cannot be used together.");
        return result;
    }

    const std::optional<std::string>& host = values.connect.has_value() ? values.connect : values.address;
    if (!host.has_value())
    {
        // Only the options of the connection are named, because the others work with the main window.
        struct Named { const char* name; bool set; };
        const Named connection_only[] =
        {
            { "session-type", values.session_type.has_value() },
            { "port", values.port.has_value() },
            { "window-title", values.window_title.has_value() },
            { "name", values.name.has_value() },
            { "username", values.username.has_value() },
            { "password", values.password.has_value() },
            { "password-stdin", values.password_stdin },
            { "display-name", values.display_name.has_value() },
            { "codec", values.codec.has_value() },
            { "color-depth", values.color_depth.has_value() },
            { "compress-ratio", values.compress_ratio.has_value() },
            { "audio", values.audio.has_value() },
            { "cursor-shape", values.cursor_shape.has_value() },
            { "cursor-position", values.cursor_position.has_value() },
            { "clipboard", values.clipboard.has_value() },
            { "desktop-effects", values.desktop_effects.has_value() },
            { "desktop-wallpaper", values.desktop_wallpaper.has_value() },
            { "font-smoothing", values.font_smoothing.has_value() },
            { "clear-clipboard", values.clear_clipboard.has_value() },
            { "lock-at-disconnect", values.lock_at_disconnect.has_value() },
            { "block-remote-input", values.block_remote_input.has_value() },
            { "router-address", values.router_address.has_value() },
            { "router-port", values.router_port.has_value() },
            { "router-username", values.router_username.has_value() },
            { "router-password", values.router_password.has_value() }
        };

        for (const Named& option : connection_only)
        {
            if (option.set)
            {
                fail(&result, std::string("Option --") + option.name + " can be used only with --connect or --address.");
                return result;
            }
        }

        result.valid = true;
        return result;
    }

    result.requested = true;

    if (host->empty())
    {
        fail(&result, "The address of the host is empty.");
        return result;
    }

    result.is_host_id = isCommandLineHostId(*host);
    if (!result.is_host_id && allDigits(*host))
    {
        // Digits are never an address: the same rule as before.
        fail(&result, "Invalid host ID.");
        return result;
    }

    result.address = *host;

    // The port.
    if (values.port.has_value())
    {
        unsigned long long port = 0;
        if (!parseNumber(*values.port, 1, 65535, &port))
        {
            fail(&result, "Invalid port: the value must be a number from 1 to 65535.");
            return result;
        }

        if (result.is_host_id)
        {
            result.warnings.push_back("Option --port is ignored with a host ID.");
        }
        else if (hasExplicitPort(result.address))
        {
            result.warnings.push_back("Option --port is ignored: the address already has a port, and it wins.");
        }
        else
        {
            result.address = addPort(result.address, port);
        }
    }

    // The name of the window.
    if (values.window_title.has_value() && values.name.has_value() && *values.window_title != *values.name)
    {
        fail(&result, "Options --window-title and --name are the same option and have different values.");
        return result;
    }

    if (values.window_title.has_value())
        result.window_title = *values.window_title;
    else if (values.name.has_value())
        result.window_title = *values.name;

    if (values.display_name.has_value())
        result.display_name = *values.display_name;

    // The credentials.
    if (values.username.has_value())
        result.username = *values.username;

    if (values.password_stdin)
    {
        result.password_source = CommandLinePassword::STANDARD_INPUT;
    }
    else if (values.password.has_value())
    {
        result.password_source = CommandLinePassword::PLAIN_ARGUMENT;
        result.password = *values.password;
        result.warnings.push_back(commandLinePasswordWarning());
    }

    // The session type.
    if (values.session_type.has_value())
    {
        struct Entry { const char* name; CommandLineSessionType type; bool view_only; };
        static const Entry kEntries[] =
        {
            { "desktop", CommandLineSessionType::DESKTOP, false },
            { "file_transfer", CommandLineSessionType::FILE_TRANSFER, false },
            { "system_info", CommandLineSessionType::SYSTEM_INFO, false },
            { "chat", CommandLineSessionType::CHAT, false },
            { "terminal", CommandLineSessionType::TERMINAL, false },
            { "desktop-manage", CommandLineSessionType::DESKTOP, false },
            { "desktop-view", CommandLineSessionType::DESKTOP, true },
            { "file-transfer", CommandLineSessionType::FILE_TRANSFER, false },
            { "system-info", CommandLineSessionType::SYSTEM_INFO, false },
            { "text-chat", CommandLineSessionType::CHAT, false }
        };

        const Entry* found = nullptr;
        for (const Entry& entry : kEntries)
        {
            if (*values.session_type == entry.name)
                found = &entry;
        }

        if (!found)
        {
            fail(&result, "Invalid session type. Possible values: desktop, file_transfer, system_info, chat, "
                          "terminal, desktop-manage, desktop-view, file-transfer, system-info, text-chat.");
            return result;
        }

        result.session_type = found->type;
        result.view_only_requested = found->view_only;
        if (found->view_only)
        {
            result.warnings.push_back("Session type desktop-view opens the ordinary desktop session: the client "
                                      "has no view-only mode, so the input is not blocked.");
        }
    }

    // The settings of the desktop session of 2.7.
    struct Flag { const char* name; const std::optional<std::string>* value; std::optional<bool>* target; };
    CommandLineDesktopOverrides& desktop = result.desktop;
    const Flag flags[] =
    {
        { "audio", &values.audio, &desktop.audio },
        { "cursor-shape", &values.cursor_shape, &desktop.cursor_shape },
        { "cursor-position", &values.cursor_position, &desktop.cursor_position },
        { "clipboard", &values.clipboard, &desktop.clipboard },
        { "desktop-effects", &values.desktop_effects, &desktop.effects },
        { "desktop-wallpaper", &values.desktop_wallpaper, &desktop.wallpaper },
        { "lock-at-disconnect", &values.lock_at_disconnect, &desktop.lock_at_disconnect },
        { "block-remote-input", &values.block_remote_input, &desktop.block_input }
    };

    for (const Flag& flag : flags)
    {
        if (!parseFlag(*flag.value, flag.target))
        {
            fail(&result, std::string("Invalid value of --") + flag.name + ". Possible values: 0, 1.");
            return result;
        }
    }

    // Options without a place in 3.x: the values are checked as in 2.7, and then ignored.
    const Flag ignored_flags[] = { { "font-smoothing", &values.font_smoothing, nullptr },
                                   { "clear-clipboard", &values.clear_clipboard, nullptr } };
    for (const Flag& flag : ignored_flags)
    {
        if (!flag.value->has_value())
            continue;

        if (**flag.value != "0" && **flag.value != "1")
        {
            fail(&result, std::string("Invalid value of --") + flag.name + ". Possible values: 0, 1.");
            return result;
        }

        result.warnings.push_back(std::string("Option --") + flag.name + " has no effect in this version.");
    }

    if (values.codec.has_value())
    {
        if (*values.codec != "vp8" && *values.codec != "vp9" && *values.codec != "zstd")
        {
            fail(&result, "Invalid value of --codec. Possible values: vp8, vp9, zstd.");
            return result;
        }

        result.warnings.push_back("Option --codec has no effect in this version.");
    }

    if (values.color_depth.has_value())
    {
        const std::string& depth = *values.color_depth;
        if (depth != "3" && depth != "6" && depth != "8" && depth != "16" && depth != "32")
        {
            fail(&result, "Invalid value of --color-depth. Possible values: 3, 6, 8, 16, 32.");
            return result;
        }

        result.warnings.push_back("Option --color-depth has no effect in this version.");
    }

    if (values.compress_ratio.has_value())
    {
        unsigned long long ratio = 0;
        if (!parseNumber(*values.compress_ratio, 1, 22, &ratio))
        {
            fail(&result, "Invalid value of --compress-ratio. Possible values: 1-22.");
            return result;
        }

        result.warnings.push_back("Option --compress-ratio has no effect in this version.");
    }

    // The router of the connection by ID is the one of the address book: it keeps the key of the router, the
    // token of the device and the second factor, none of which the command line can carry.
    for (const char* name : { "router-address", "router-port", "router-username", "router-password" })
    {
        const bool set =
            (std::string(name) == "router-address" && values.router_address.has_value()) ||
            (std::string(name) == "router-port" && values.router_port.has_value()) ||
            (std::string(name) == "router-username" && values.router_username.has_value()) ||
            (std::string(name) == "router-password" && values.router_password.has_value());

        if (set)
        {
            result.warnings.push_back(std::string("Option --") + name + " is ignored: the router is taken from the "
                                      "address book of the client.");
        }
    }

    result.valid = true;
    return result;
}

//--------------------------------------------------------------------------------------------------
std::vector<std::string> redactArguments(const std::vector<std::string>& arguments)
{
    std::vector<std::string> result;
    result.reserve(arguments.size());

    bool hide_next = false;
    for (const std::string& argument : arguments)
    {
        if (hide_next)
        {
            hide_next = false;
            result.push_back("***");
            continue;
        }

        bool has_value = false;
        const std::string name = optionName(argument, &has_value);
        if (name == "password" || name == "router-password")
        {
            if (has_value)
                result.push_back(argument.substr(0, argument.find('=') + 1) + "***");
            else
            {
                result.push_back(argument);
                hide_next = true;
            }
            continue;
        }

        result.push_back(argument);
    }

    return result;
}
