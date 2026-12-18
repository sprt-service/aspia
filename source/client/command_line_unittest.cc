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

#include <gtest/gtest.h>

#include <set>
#include <string>

namespace {

// Not a real password: the tests look for it in every text the module produces.
const char kMarker[] = "not-a-real-secret-0xC0FFEE";

CommandLineValues connectTo(const std::string& host)
{
    CommandLineValues values;
    values.connect = host;
    return values;
}

CommandLineValues addressOf(const std::string& host)
{
    CommandLineValues values;
    values.address = host;
    return values;
}

bool hasWarning(const CommandLineConnection& result, const std::string& part)
{
    for (const std::string& warning : result.warnings)
    {
        if (warning.find(part) != std::string::npos)
            return true;
    }
    return false;
}

std::string everythingSaid(const CommandLineConnection& result)
{
    std::string text = result.error;
    for (const std::string& warning : result.warnings)
        text += "\n" + warning;
    return text;
}

} // namespace

//--------------------------------------------------------------------------------------------------
// P0.1: --address is the same as --connect, both for an ID and for an address.
TEST(CommandLineTest, AddressWorksAsConnect)
{
    const CommandLineConnection by_address = resolveConnection(addressOf("1"));
    const CommandLineConnection by_connect = resolveConnection(connectTo("1"));

    ASSERT_TRUE(by_address.valid);
    ASSERT_TRUE(by_connect.valid);
    EXPECT_TRUE(by_address.requested);
    EXPECT_TRUE(by_address.is_host_id);
    EXPECT_EQ(by_address.address, by_connect.address);
    EXPECT_EQ(by_address.is_host_id, by_connect.is_host_id);

    const CommandLineConnection host = resolveConnection(addressOf("host.example.com"));
    ASSERT_TRUE(host.valid);
    EXPECT_FALSE(host.is_host_id);
    EXPECT_EQ(host.address, "host.example.com");
}

//--------------------------------------------------------------------------------------------------
// P0.1: two ways to name the host are ambiguous, even when they agree.
TEST(CommandLineTest, AddressTogetherWithConnectIsRejected)
{
    CommandLineValues values = connectTo("1");
    values.address = "2";
    values.password = kMarker;

    CommandLineConnection result = resolveConnection(values);
    EXPECT_FALSE(result.valid);
    EXPECT_FALSE(result.error.empty());
    EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);

    values.address = "1";
    EXPECT_FALSE(resolveConnection(values).valid);
}

//--------------------------------------------------------------------------------------------------
// The ID of the host: digits only, not zero, fits 64 bits. Other digits are not an address.
TEST(CommandLineTest, HostIdRules)
{
    EXPECT_TRUE(isCommandLineHostId("1"));
    EXPECT_TRUE(isCommandLineHostId("18446744073709551615"));
    EXPECT_FALSE(isCommandLineHostId("0"));
    EXPECT_FALSE(isCommandLineHostId(""));
    EXPECT_FALSE(isCommandLineHostId("18446744073709551616"));
    EXPECT_FALSE(isCommandLineHostId("12a"));
    EXPECT_FALSE(isCommandLineHostId("1.2.3.4"));
    EXPECT_FALSE(isCommandLineHostId("-1"));
    EXPECT_FALSE(isCommandLineHostId(" 1"));

    EXPECT_FALSE(resolveConnection(connectTo("0")).valid);
    EXPECT_FALSE(resolveConnection(addressOf("18446744073709551616")).valid);
    EXPECT_FALSE(resolveConnection(addressOf("")).valid);
    EXPECT_TRUE(resolveConnection(addressOf("10.0.0.5")).valid);
}

//--------------------------------------------------------------------------------------------------
// P0.2 and the check of the task: --address 1 --username u --password p --session-type desktop-manage
// is not an error about the host ID.
TEST(CommandLineTest, UsernameAndPasswordAreAllowedWithHostId)
{
    CommandLineValues values = addressOf("1");
    values.username = "u";
    values.password = "p";
    values.session_type = "desktop-manage";

    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_TRUE(result.is_host_id);
    EXPECT_EQ(result.username, "u");
    EXPECT_EQ(result.password_source, CommandLinePassword::PLAIN_ARGUMENT);
    EXPECT_EQ(result.password, "p");
    ASSERT_TRUE(result.session_type.has_value());
    EXPECT_EQ(*result.session_type, CommandLineSessionType::DESKTOP);
    EXPECT_TRUE(result.hasCredentials());
}

//--------------------------------------------------------------------------------------------------
TEST(CommandLineTest, UsernameAndPasswordAreAllowedWithAddress)
{
    CommandLineValues values = connectTo("host.example.com");
    values.username = "u";
    values.password = "p";

    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_FALSE(result.is_host_id);
    EXPECT_EQ(result.username, "u");
    EXPECT_EQ(result.password, "p");
}

//--------------------------------------------------------------------------------------------------
// --password-stdin of 3.x keeps working, with an ID as well. The caller reads the password itself.
TEST(CommandLineTest, PasswordStdinKeepsWorking)
{
    CommandLineValues values = connectTo("host.example.com");
    values.username = "u";
    values.password_stdin = true;

    CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_EQ(result.password_source, CommandLinePassword::STANDARD_INPUT);
    EXPECT_TRUE(result.password.empty());
    EXPECT_FALSE(hasWarning(result, "visible"));

    values.connect = "1";
    result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_EQ(result.password_source, CommandLinePassword::STANDARD_INPUT);
}

//--------------------------------------------------------------------------------------------------
// --password together with --password-stdin is rejected, and the value is not repeated anywhere.
TEST(CommandLineTest, PasswordWithPasswordStdinIsRejectedWithoutTheValue)
{
    CommandLineValues values = addressOf("1");
    values.username = "u";
    values.password = kMarker;
    values.password_stdin = true;

    const CommandLineConnection result = resolveConnection(values);
    EXPECT_FALSE(result.valid);
    EXPECT_FALSE(result.error.empty());
    EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);
    EXPECT_TRUE(result.password.empty());
}

//--------------------------------------------------------------------------------------------------
// The plain password works and warns about itself, without the value.
TEST(CommandLineTest, PlainPasswordWarnsAndStaysOutOfTheText)
{
    CommandLineValues values = addressOf("1");
    values.username = "u";
    values.password = kMarker;

    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid);
    EXPECT_TRUE(hasWarning(result, "--password-stdin"));
    EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);
}

//--------------------------------------------------------------------------------------------------
// No secret in any text of an error, whatever else is wrong with the command line.
TEST(CommandLineTest, ErrorsNeverContainSecrets)
{
    const CommandLineValues bad_cases[] = {
        [] { CommandLineValues v = addressOf("1"); v.password = kMarker; v.port = "99999"; return v; }(),
        [] { CommandLineValues v = addressOf("1"); v.password = kMarker; v.session_type = kMarker; return v; }(),
        [] { CommandLineValues v = addressOf("1"); v.password = kMarker; v.audio = "2"; return v; }(),
        [] { CommandLineValues v = addressOf("1"); v.router_password = kMarker; v.codec = "h264"; return v; }(),
        [] { CommandLineValues v; v.password = kMarker; return v; }(),
        [] { CommandLineValues v; v.router_password = kMarker; v.username = "u"; return v; }(),
        [] { CommandLineValues v = addressOf("0"); v.password = kMarker; return v; }(),
        [] { CommandLineValues v = addressOf("1"); v.password = kMarker; v.name = "a"; v.window_title = "b"; return v; }(),
    };

    for (const CommandLineValues& values : bad_cases)
    {
        const CommandLineConnection result = resolveConnection(values);
        EXPECT_FALSE(result.valid);
        EXPECT_FALSE(result.error.empty());
        EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);
    }

    // And in the warnings of the valid ones.
    CommandLineValues values = addressOf("1");
    values.password = kMarker;
    values.router_password = kMarker;
    values.router_username = kMarker;
    values.session_type = "desktop-view";
    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);
}

//--------------------------------------------------------------------------------------------------
// The log shows the command line without the passwords, in every spelling Qt accepts.
TEST(CommandLineTest, RedactArgumentsHidesPasswords)
{
    const std::vector<std::string> arguments = {
        "client.exe", "--address", "1", "--username", "u", "--password", kMarker, "--router-password", kMarker,
        "--password-stdin", "-password", kMarker, "/router-password", kMarker };

    const std::vector<std::string> redacted = redactArguments(arguments);
    ASSERT_EQ(redacted.size(), arguments.size());
    EXPECT_EQ(redacted[0], "client.exe");
    EXPECT_EQ(redacted[1], "--address");
    EXPECT_EQ(redacted[2], "1");
    EXPECT_EQ(redacted[4], "u");
    EXPECT_EQ(redacted[5], "--password");
    EXPECT_EQ(redacted[6], "***");
    EXPECT_EQ(redacted[7], "--router-password");
    EXPECT_EQ(redacted[8], "***");
    EXPECT_EQ(redacted[9], "--password-stdin");
    EXPECT_EQ(redacted[11], "***");
    EXPECT_EQ(redacted[13], "***");

    for (const std::string& argument : redacted)
        EXPECT_EQ(argument.find(kMarker), std::string::npos);

    const std::vector<std::string> joined = redactArguments({ "--password=" + std::string(kMarker),
                                                              "--router-password=" + std::string(kMarker),
                                                              "--username=u", "--password" });
    EXPECT_EQ(joined[0], "--password=***");
    EXPECT_EQ(joined[1], "--router-password=***");
    EXPECT_EQ(joined[2], "--username=u");
    EXPECT_EQ(joined[3], "--password");
}

//--------------------------------------------------------------------------------------------------
// P0.3, the part the parser decides: the credentials of the command line are reported so the caller
// skips the saved ones; without them nothing changes (saved, dialog, one-time password).
TEST(CommandLineTest, CredentialsOfTheCommandLineAreReportedOnlyWhenGiven)
{
    CommandLineConnection result = resolveConnection(addressOf("1"));
    ASSERT_TRUE(result.valid);
    EXPECT_FALSE(result.hasCredentials());
    EXPECT_TRUE(result.username.empty());
    EXPECT_EQ(result.password_source, CommandLinePassword::NOT_SET);

    CommandLineValues values = addressOf("1");
    values.username = "u";
    result = resolveConnection(values);
    EXPECT_TRUE(result.hasCredentials());

    values = addressOf("1");
    values.password = "p";
    result = resolveConnection(values);
    EXPECT_TRUE(result.hasCredentials());

    values = addressOf("1");
    values.password_stdin = true;
    result = resolveConnection(values);
    EXPECT_TRUE(result.hasCredentials()); // The password comes from the standard input.
}

//--------------------------------------------------------------------------------------------------
// P0.4: the names of 2.7 and of 3.x give the same session; without the option the settings decide.
TEST(CommandLineTest, SessionTypeNamesOfBothVersions)
{
    struct Case { const char* name; CommandLineSessionType type; bool view_only; };
    const Case cases[] = {
        { "desktop", CommandLineSessionType::DESKTOP, false },
        { "file_transfer", CommandLineSessionType::FILE_TRANSFER, false },
        { "system_info", CommandLineSessionType::SYSTEM_INFO, false },
        { "chat", CommandLineSessionType::CHAT, false },
        { "terminal", CommandLineSessionType::TERMINAL, false },
        { "desktop-manage", CommandLineSessionType::DESKTOP, false },
        { "desktop-view", CommandLineSessionType::DESKTOP, true },
        { "file-transfer", CommandLineSessionType::FILE_TRANSFER, false },
        { "system-info", CommandLineSessionType::SYSTEM_INFO, false },
        { "text-chat", CommandLineSessionType::CHAT, false },
    };

    for (const Case& test : cases)
    {
        CommandLineValues values = addressOf("1");
        values.session_type = test.name;

        const CommandLineConnection result = resolveConnection(values);
        ASSERT_TRUE(result.valid) << test.name;
        ASSERT_TRUE(result.session_type.has_value()) << test.name;
        EXPECT_EQ(*result.session_type, test.type) << test.name;
        EXPECT_EQ(result.view_only_requested, test.view_only) << test.name;
    }

    EXPECT_FALSE(resolveConnection(addressOf("1")).session_type.has_value());

    for (const char* wrong : { "", "Desktop", "desktop_manage", "file-transfer ", "text_chat", "view" })
    {
        CommandLineValues values = addressOf("1");
        values.session_type = wrong;
        EXPECT_FALSE(resolveConnection(values).valid) << wrong;
    }
}

//--------------------------------------------------------------------------------------------------
// desktop-view is not a lie: the client has no view-only mode, and the user is told.
TEST(CommandLineTest, DesktopViewWarnsThatItIsNotViewOnly)
{
    CommandLineValues values = addressOf("1");
    values.session_type = "desktop-view";

    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid);
    EXPECT_TRUE(hasWarning(result, "no view-only mode"));
}

//--------------------------------------------------------------------------------------------------
// P0.5: --port is added to an address without a port; the port of the address wins; an ID has no port.
TEST(CommandLineTest, PortRules)
{
    auto resolve = [](const std::string& host, const std::string& port)
    {
        CommandLineValues values = addressOf(host);
        values.port = port;
        return resolveConnection(values);
    };

    CommandLineConnection result = resolve("host.example.com", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "host.example.com:9000");
    EXPECT_TRUE(result.warnings.empty());

    result = resolve("host.example.com:8051", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "host.example.com:8051");
    EXPECT_TRUE(hasWarning(result, "address already has a port"));

    result = resolve("host.example.com:9000", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "host.example.com:9000");

    result = resolve("10.0.0.5", "65535");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "10.0.0.5:65535");

    result = resolve("[::1]", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "[::1]:9000");

    result = resolve("[::1]:8051", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "[::1]:8051");

    result = resolve("fe80::1", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.address, "[fe80::1]:9000");

    result = resolve("12345", "9000");
    ASSERT_TRUE(result.valid);
    EXPECT_TRUE(result.is_host_id);
    EXPECT_EQ(result.address, "12345");
    EXPECT_TRUE(hasWarning(result, "ignored with a host ID"));

    // Without --port the address is passed as typed, the default port is the job of the connection.
    result = resolveConnection(addressOf("host.example.com"));
    EXPECT_EQ(result.address, "host.example.com");

    for (const char* wrong : { "", "0", "65536", "-1", "80a", " 80", "99999999999999999999" })
        EXPECT_FALSE(resolve("host.example.com", wrong).valid) << wrong;
}

//--------------------------------------------------------------------------------------------------
// P0.5: --name and --window-title are the same option, --display-name is its own.
TEST(CommandLineTest, NamesOfTheHostAndOfTheUser)
{
    CommandLineValues values = addressOf("1");
    values.name = "Server";
    values.display_name = "Me";

    CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.window_title, "Server");
    EXPECT_EQ(result.display_name, "Me");

    values = addressOf("1");
    values.window_title = "Title";
    result = resolveConnection(values);
    ASSERT_TRUE(result.valid);
    EXPECT_EQ(result.window_title, "Title");

    values.name = "Title";
    EXPECT_TRUE(resolveConnection(values).valid);

    values.name = "Other";
    EXPECT_FALSE(resolveConnection(values).valid);
}

//--------------------------------------------------------------------------------------------------
// The options of the connection without a host are an error, as --session-type was before.
TEST(CommandLineTest, ConnectionOptionsNeedAHost)
{
    EXPECT_TRUE(resolveConnection(CommandLineValues()).valid);
    EXPECT_FALSE(resolveConnection(CommandLineValues()).requested);

    const auto set = {
        +[](CommandLineValues& v) { v.session_type = "desktop"; },
        +[](CommandLineValues& v) { v.port = "8050"; },
        +[](CommandLineValues& v) { v.name = "a"; },
        +[](CommandLineValues& v) { v.window_title = "a"; },
        +[](CommandLineValues& v) { v.username = "u"; },
        +[](CommandLineValues& v) { v.password = "p"; },
        +[](CommandLineValues& v) { v.password_stdin = true; },
        +[](CommandLineValues& v) { v.display_name = "a"; },
        +[](CommandLineValues& v) { v.audio = "1"; },
        +[](CommandLineValues& v) { v.router_address = "r"; },
    };

    for (auto apply : set)
    {
        CommandLineValues values;
        apply(values);

        const CommandLineConnection result = resolveConnection(values);
        EXPECT_FALSE(result.valid);
        EXPECT_NE(result.error.find("--connect or --address"), std::string::npos);
    }
}

//--------------------------------------------------------------------------------------------------
// P1: the settings of the desktop session of 2.7 are 0 or 1, and the ones that map are passed on.
TEST(CommandLineTest, DesktopFlags)
{
    CommandLineValues values = addressOf("1");
    values.audio = "0";
    values.cursor_shape = "1";
    values.cursor_position = "1";
    values.clipboard = "0";
    values.desktop_effects = "1";
    values.desktop_wallpaper = "0";
    values.lock_at_disconnect = "1";
    values.block_remote_input = "1";

    CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_FALSE(result.desktop.isEmpty());
    EXPECT_EQ(result.desktop.audio, std::optional<bool>(false));
    EXPECT_EQ(result.desktop.cursor_shape, std::optional<bool>(true));
    EXPECT_EQ(result.desktop.cursor_position, std::optional<bool>(true));
    EXPECT_EQ(result.desktop.clipboard, std::optional<bool>(false));
    EXPECT_EQ(result.desktop.effects, std::optional<bool>(true));
    EXPECT_EQ(result.desktop.wallpaper, std::optional<bool>(false));
    EXPECT_EQ(result.desktop.lock_at_disconnect, std::optional<bool>(true));
    EXPECT_EQ(result.desktop.block_input, std::optional<bool>(true));

    EXPECT_TRUE(resolveConnection(addressOf("1")).desktop.isEmpty());

    for (const char* wrong : { "", "2", "true", "yes", "01" })
    {
        values = addressOf("1");
        values.audio = wrong;
        EXPECT_FALSE(resolveConnection(values).valid) << wrong;
    }
}

//--------------------------------------------------------------------------------------------------
// P1: what has no place in 3.x is checked like in 2.7 and then ignored with a warning, never a failure.
TEST(CommandLineTest, UnmappedOptionsAreAcceptedWithAWarning)
{
    CommandLineValues values = addressOf("1");
    values.codec = "vp9";
    values.color_depth = "16";
    values.compress_ratio = "22";
    values.font_smoothing = "0";
    values.clear_clipboard = "1";

    CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    for (const char* option : { "--codec", "--color-depth", "--compress-ratio", "--font-smoothing",
                                "--clear-clipboard" })
    {
        EXPECT_TRUE(hasWarning(result, option)) << option;
    }
    EXPECT_TRUE(result.desktop.isEmpty());

    for (auto wrong : { std::make_pair("codec", "h264"), std::make_pair("color-depth", "24"),
                        std::make_pair("compress-ratio", "0"), std::make_pair("compress-ratio", "23"),
                        std::make_pair("font-smoothing", "2"), std::make_pair("clear-clipboard", "x") })
    {
        values = addressOf("1");
        const std::string name = wrong.first;
        if (name == "codec") values.codec = wrong.second;
        if (name == "color-depth") values.color_depth = wrong.second;
        if (name == "compress-ratio") values.compress_ratio = wrong.second;
        if (name == "font-smoothing") values.font_smoothing = wrong.second;
        if (name == "clear-clipboard") values.clear_clipboard = wrong.second;
        EXPECT_FALSE(resolveConnection(values).valid) << name << "=" << wrong.second;
    }
}

//--------------------------------------------------------------------------------------------------
// P0.6: the router of 2.7 is accepted so the old scripts do not fail, and is not used: the warning says so.
TEST(CommandLineTest, RouterOptionsAreAcceptedAndIgnoredWithAWarning)
{
    CommandLineValues values = addressOf("1");
    values.router_address = "router.example.com";
    values.router_port = "8060";
    values.router_username = "ru";
    values.router_password = kMarker;

    const CommandLineConnection result = resolveConnection(values);
    ASSERT_TRUE(result.valid) << result.error;
    EXPECT_TRUE(hasWarning(result, "--router-address is ignored"));
    EXPECT_TRUE(hasWarning(result, "--router-port is ignored"));
    EXPECT_TRUE(hasWarning(result, "--router-username is ignored"));
    EXPECT_TRUE(hasWarning(result, "--router-password is ignored"));
    EXPECT_EQ(everythingSaid(result).find(kMarker), std::string::npos);
    EXPECT_EQ(everythingSaid(result).find("router.example.com"), std::string::npos);
}

//--------------------------------------------------------------------------------------------------
// P0.8: the table the help is built from carries both sets of names, once each, and no secret default.
TEST(CommandLineTest, HelpTableHasTheNamesOfBothVersions)
{
    std::set<std::string> names;
    for (size_t i = 0; i < kCommandLineOptionsCount; ++i)
    {
        const CommandLineOptionSpec& spec = kCommandLineOptions[i];
        ASSERT_NE(spec.name, nullptr);
        ASSERT_NE(spec.value_name, nullptr);
        ASSERT_NE(spec.description, nullptr);
        EXPECT_FALSE(std::string(spec.description).empty()) << spec.name;
        EXPECT_TRUE(names.insert(spec.name).second) << "duplicate " << spec.name;
    }

    // 3.x.
    for (const char* name : { "select-database", "connect", "session-type", "window-title", "username",
                              "password-stdin", "display-name" })
    {
        EXPECT_TRUE(names.count(name)) << name;
    }

    // 2.7.
    for (const char* name : { "address", "port", "name", "username", "password", "display-name", "session-type",
                              "codec", "color-depth", "compress-ratio", "audio", "cursor-shape", "cursor-position",
                              "clipboard", "desktop-effects", "desktop-wallpaper", "font-smoothing",
                              "clear-clipboard", "lock-at-disconnect", "block-remote-input", "router-address",
                              "router-port", "router-username", "router-password" })
    {
        EXPECT_TRUE(names.count(name)) << name;
    }

    // The options without a value have an empty value name, the ones with a value have a name.
    for (size_t i = 0; i < kCommandLineOptionsCount; ++i)
    {
        const std::string name = kCommandLineOptions[i].name;
        const bool flag = name == "select-database" || name == "password-stdin";
        EXPECT_EQ(std::string(kCommandLineOptions[i].value_name).empty(), flag) << name;
    }

    // The help warns about the plain password.
    for (size_t i = 0; i < kCommandLineOptionsCount; ++i)
    {
        if (std::string(kCommandLineOptions[i].name) == "password")
            EXPECT_NE(std::string(kCommandLineOptions[i].description).find("--password-stdin"), std::string::npos);
    }
}
