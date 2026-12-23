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

#include <QSysInfo>

#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include "version.h"
#include "base/logging.h"
#include "base/sys_info.h"
#include "client/application.h"
#include "client/command_line.h"

#if defined(Q_OS_MACOS)
#include "base/process_util.h"
#endif // defined(Q_OS_MACOS)

#if defined(Q_OS_ANDROID)
#include <QCoreApplication>
#include <QJniObject>
#include <QWidget>

#include "client/android/main_window.h"
#include "common/android/message_dialog.h"
#else
#include <QCommandLineParser>
#include <QDir>
#include <QProcess>

#include "base/build_config.h"
#include "base/string_util.h"
#include "base/net/address.h"
#include "client/desktop/app_lock.h"
#include "client/desktop/main_window.h"
#include "client/desktop/standalone_client.h"
#include "client/desktop/update_settings_dialog.h"
#include "client/mcp/mcp_worker.h"
#include "client/mcp/tools/mcp_utils.h"
#include "client/storage/database_migration.h"
#include "client/storage/first_run.h"
#include "client/storage/master_password.h"
#include "client/storage/secret_slot.h"
#include "client/storage/settings_store.h"
#include "client/storage/system_settings.h"
#include "client/storage/user_settings.h"
#include "common/desktop/msg_box.h"
#include "common/desktop/update_dialog.h"
#endif // defined(Q_OS_ANDROID)

#if !defined(Q_OS_ANDROID)
namespace {

//--------------------------------------------------------------------------------------------------
bool openOnlyDatabase(const QList<Database::Info>& databases)
{
    if (databases.size() != 1 || !databases.first().auto_unlock)
        return false;

    Database::select(databases.first().id);
    return MasterPassword::autoUnlock();
}

//--------------------------------------------------------------------------------------------------
// Makes the database of the first start when the computer has none. A database that exists is not
// touched. Returns false when the first start failed: the user has been told, and nothing was created
// (the log has the reason, with no secrets).
bool prepareFirstStart()
{
    const FirstRun::Result result = FirstRun::run();
    if (result == FirstRun::Result::NOT_NEEDED || result == FirstRun::Result::DONE)
        return true;

    QString message;

    if (result == FirstRun::Result::KEYSTORE_UNAVAILABLE)
    {
        message = QApplication::translate(
            "Client", "The database could not be prepared automatically: the data protection of the "
                      "system (DPAPI) does not work for the current user. No database was created and "
                      "no data was lost. The details are in the log.");
    }
    else
    {
        message = QApplication::translate(
            "Client", "The database could not be prepared automatically. No database was created and "
                      "no data was lost. The details are in the log.");
    }

    LOG(ERROR) << "The first start failed, no database was created:" << message;

    fprintf(stderr, "Error: %s\n", message.toLocal8Bit().constData());
    MsgBox::warning(nullptr, message);
    return false;
}

//--------------------------------------------------------------------------------------------------
proto::peer::SessionType toSessionType(CommandLineSessionType type)
{
    switch (type)
    {
        case CommandLineSessionType::FILE_TRANSFER:
            return proto::peer::SESSION_TYPE_FILE_TRANSFER;

        case CommandLineSessionType::SYSTEM_INFO:
            return proto::peer::SESSION_TYPE_SYSTEM_INFO;

        case CommandLineSessionType::CHAT:
            return proto::peer::SESSION_TYPE_CHAT;

        case CommandLineSessionType::TERMINAL:
            return proto::peer::SESSION_TYPE_TERMINAL;

        case CommandLineSessionType::DESKTOP:
        default:
            return proto::peer::SESSION_TYPE_DESKTOP;
    }
}

//--------------------------------------------------------------------------------------------------
// The command line for the log: the passwords are replaced.
QStringList redactedArguments(const QStringList& arguments)
{
    std::vector<std::string> source;
    source.reserve(static_cast<size_t>(arguments.size()));
    for (const QString& argument : arguments)
        source.push_back(argument.toStdString());

    QStringList result;
    for (const std::string& argument : redactArguments(source))
        result.append(QString::fromStdString(argument));

    return result;
}

//--------------------------------------------------------------------------------------------------
std::optional<std::string> optionValue(const QCommandLineParser& parser, const char* name)
{
    if (!parser.isSet(QString::fromLatin1(name)))
        return std::nullopt;

    return parser.value(QString::fromLatin1(name)).toStdString();
}

//--------------------------------------------------------------------------------------------------
CommandLineValues valuesOf(const QCommandLineParser& parser)
{
    CommandLineValues values;
    values.connect = optionValue(parser, "connect");
    values.address = optionValue(parser, "address");
    values.port = optionValue(parser, "port");
    values.window_title = optionValue(parser, "window-title");
    values.name = optionValue(parser, "name");
    values.display_name = optionValue(parser, "display-name");
    values.session_type = optionValue(parser, "session-type");
    values.username = optionValue(parser, "username");
    values.password = optionValue(parser, "password");
    values.password_stdin = parser.isSet(QStringLiteral("password-stdin"));
    values.codec = optionValue(parser, "codec");
    values.color_depth = optionValue(parser, "color-depth");
    values.compress_ratio = optionValue(parser, "compress-ratio");
    values.audio = optionValue(parser, "audio");
    values.cursor_shape = optionValue(parser, "cursor-shape");
    values.cursor_position = optionValue(parser, "cursor-position");
    values.clipboard = optionValue(parser, "clipboard");
    values.desktop_effects = optionValue(parser, "desktop-effects");
    values.desktop_wallpaper = optionValue(parser, "desktop-wallpaper");
    values.font_smoothing = optionValue(parser, "font-smoothing");
    values.clear_clipboard = optionValue(parser, "clear-clipboard");
    values.lock_at_disconnect = optionValue(parser, "lock-at-disconnect");
    values.block_remote_input = optionValue(parser, "block-remote-input");
    values.router_address = optionValue(parser, "router-address");
    values.router_port = optionValue(parser, "router-port");
    values.router_username = optionValue(parser, "router-username");
    values.router_password = optionValue(parser, "router-password");
    return values;
}

//--------------------------------------------------------------------------------------------------
SecureString readPassword()
{
    QFile input;
    if (!input.open(stdin, QIODevice::ReadOnly))
    {
        LOG(ERROR) << "Unable to open the standard input";
        return SecureString();
    }

    const SecureByteArray line(input.readLine());

    qsizetype size = line.size();
    while (size > 0 && (line.constData()[size - 1] == '\n' || line.constData()[size - 1] == '\r'))
        --size;

    return SecureString::fromUtf8(SecureByteArray(line.constData(), size));
}

//--------------------------------------------------------------------------------------------------
int startStandalone(Application& application, const HostConfig& host, const QString& display_name,
                    proto::peer::SessionType session_type, const CommandLineDesktopOverrides& desktop)
{
    StandaloneClient client;
    client.setDesktopOverrides(desktop);
    if (!client.start(host, display_name, session_type))
        return 0;

    return application.exec();
}

//--------------------------------------------------------------------------------------------------
int connectByHostId(Application& application, const HostConfig& host, const QString& display_name,
                    proto::peer::SessionType session_type, const CommandLineDesktopOverrides& desktop)
{
    // A computer with no database gets one before it is chosen, so the connection by the ID of a host
    // needs no master password and no dialog.
    if (!prepareFirstStart())
        return 1;

    Database::ensureDefaultId(Database::list());

    const QString database_id = Database::defaultId();
    if (database_id.isEmpty())
    {
        LOG(ERROR) << "No database to connect from";
        MsgBox::warning(nullptr, QApplication::translate("Client", "No database to connect from."));
        return 1;
    }

    Database::select(database_id);
    if (!MasterPassword::autoUnlock() && AppLock::unlock(false) != AppLock::Result::UNLOCKED)
        return 0;

    application.loadSettings(Application::Mode::STANDALONE_ROUTER);

    const QString name = display_name.isEmpty() ? SettingsStore().displayName() : display_name;
    return startStandalone(application, host, name, session_type, desktop);
}

//--------------------------------------------------------------------------------------------------
int connectByHostAddress(Application& application, const HostConfig& host, const QString& display_name,
                         proto::peer::SessionType session_type, const CommandLineDesktopOverrides& desktop)
{
    if (!Address::fromString(host.address(), kDefaultHostTcpPort).isValid())
    {
        LOG(ERROR) << "Invalid host address:" << host.address();
        MsgBox::warning(nullptr, QApplication::translate("Client", "Invalid host address: %1.").arg(host.address()));
        return 1;
    }

    if (!ProxySettings::environmentSettings())
    {
        MsgBox::warning(nullptr, QApplication::translate("Client", "Invalid value of the environment variable %1.")
            .arg(QString::fromLatin1(ProxySettings::kEnvironmentVariable)));
        return 1;
    }

    application.loadSettings(Application::Mode::STANDALONE_DIRECT);
    return startStandalone(application, host, display_name, session_type, desktop);
}

//--------------------------------------------------------------------------------------------------
void backupOnStartup()
{
    Database& db = Database::instance();

    SettingsStore store(db);
    if (!store.isBackupOnStartupEnabled())
        return;

    const QString directory = store.backupPath();

    switch (AutoBackup::run(db, directory, store.backupRetention()))
    {
        case Backup::Result::SUCCESS:
            break;

        case Backup::Result::FILE_ERROR:
            MsgBox::warning(nullptr, QApplication::translate(
                "Client", "Unable to create a backup in the directory \"%1\".")
                    .arg(QDir::toNativeSeparators(directory)));
            break;

        case Backup::Result::UNREADABLE_RECORD:
            MsgBox::warning(nullptr, QApplication::translate(
                "Client", "Unable to create a backup. Some records of the database are damaged. Fix or "
                          "delete them."));
            break;

        default:
            MsgBox::warning(nullptr, QApplication::translate("Client", "Unable to create a backup."));
            break;
    }
}

} // namespace
#endif // !defined(Q_OS_ANDROID)

//--------------------------------------------------------------------------------------------------
int main(int argc, char* argv[])
{
#if defined(Q_OS_ANDROID)
    // When the Qt event loop ends, Qt's Android platform calls exit(), which runs the C++ runtime's
    // global destructors (__cxa_finalize). Those tear down std::thread/std::mutex statics while
    // Android's own threads (notably the HWUI render threads "hwuiTask") are still running, so a
    // render thread locks an already-destroyed mutex and the process aborts with
    // "FORTIFY: pthread_mutex_lock called on a destroyed mutex" (SIGABRT). This is a long-standing
    // Qt-on-Android shutdown race. QT_ANDROID_NO_EXIT_CALL makes Qt skip that exit() call, so the
    // global destructors are not run and the race cannot occur (Android reclaims the process).
    // Refs:
    //   https://bugreports.qt.io/browse/QTBUG-85449
    //   https://bugreports.qt.io/browse/QTBUG-82617
    //   https://developernote.com/2022/03/crash-at-std-thread-and-std-mutex-destructors-on-android/
    qputenv("QT_ANDROID_NO_EXIT_CALL", "1");

    // Force the software (raster) widget backing store. The app uses no OpenGL widgets, so the RHI
    // compositor is only pulled in for translucent top-level surfaces (dialogs, bottom sheets, menus).
    // Its QOpenGLContext::makeCurrent aborts with a qFatal (SIGABRT) when the surface is momentarily
    // invalid - e.g. while the on-screen keyboard is shown during a repaint. Raster avoids OpenGL
    // entirely and removes that crash.
    qputenv("QT_WIDGETS_RHI", "0");
#endif // defined(Q_OS_ANDROID)

    Q_INIT_RESOURCE(common);
    Q_INIT_RESOURCE(common_translations);

    LoggingSettings logging_settings;

#if defined(Q_OS_ANDROID)
    // Android defaults to logcat only (LOG_TO_STDOUT). Also write a log file so it can be pulled from
    // devices whose logcat is restricted (e.g. Huawei), then point that file at the external app files
    // dir (/sdcard/Android/data/<package>/files/log) so adb can pull it without root.
    logging_settings.destination = LOG_TO_ALL;

    QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (context.isValid())
    {
        QJniObject files_dir = context.callObjectMethod(
            "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;", nullptr);
        if (files_dir.isValid())
        {
            logging_settings.log_dir =
                files_dir.callObjectMethod<jstring>("getAbsolutePath").toString() + "/log";
        }
    }
#endif // defined(Q_OS_ANDROID)

    ScopedLogging scoped_logging(logging_settings);

    Application::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);

#if defined(Q_OS_MACOS)
    // The update is installed by an instance launched through Authorization Services, and without the
    // identity of root the installation is refused.
    ProcessUtil::restartAsRoot(argv);
#endif // defined(Q_OS_MACOS)

#if !defined(Q_OS_ANDROID)
    // Tells the state of the secret slot of this image by the exit code only: 0 - a password is
    // there, 10 - the slot is empty (as built), 11 - the slot is damaged. Nothing is printed and the
    // password is not read. Done before any application object is made, so it needs no screen, no
    // database and no network.
    if (argc == 2 && qstrcmp(argv[1], "--check-secret-slot") == 0)
        return secret_slot::checkExitCode();

    if (argc == 2 && qstrcmp(argv[1], "--mcp") == 0)
    {
        QCoreApplication application(argc, argv);
        return McpWorker::runBridge();
    }

    if (argc == 3 || argc == 4)
    {
        auto option_value = [](const char* argument, const char* option)
        {
            size_t length = qstrlen(option);
            if (qstrncmp(argument, option, length) != 0)
                return QString();
            return QString::fromLocal8Bit(argument + length);
        };

        QString locale = option_value(argv[2], "--locale=");
        bool update = qstrcmp(argv[1], "--update") == 0;
        bool update_settings = qstrcmp(argv[1], "--update-settings") == 0;

        if ((update || update_settings) && !locale.isEmpty())
        {
#if defined(Q_OS_LINUX)
            qputenv("QT_QPA_PLATFORM", "xcb");
#endif // defined(Q_OS_LINUX)

            GuiApplication application(argc, argv);
            application.setLocale(locale);

            if (update_settings)
            {
                UpdateSettingsDialog dialog;
                return dialog.exec() == QDialog::Accepted ? 0 : 1;
            }

            ProxySettings proxy;
            if (argc == 4)
            {
                std::optional<ProxySettings> argument = ProxySettings::proxyFromArgument(
                    option_value(argv[3], "--proxy="));
                if (!argument)
                {
                    LOG(ERROR) << "Invalid proxy argument";
                    return 2;
                }

                proxy = *argument;
            }

            SystemSettings settings;
            UpdateDialog dialog(settings.updateServer(), settings.updateChannel(), "client", proxy, QVersionNumber(),
                                UpdateDialog::Action::INSTALL);

            return dialog.exec() == QDialog::Accepted ?
                UpdateDialog::kInstalledExitCode : UpdateDialog::kClosedExitCode;
        }
    }
#endif // !defined(Q_OS_ANDROID)

    Application application(argc, argv);

    LOG(INFO) << "Version:" << ASPIA_VERSION_STRING << "(arch:" << QSysInfo::buildCpuArchitecture() << ")";
#if defined(GIT_CURRENT_BRANCH) && defined(GIT_COMMIT_HASH)
    LOG(INFO) << "Git branch:" << GIT_CURRENT_BRANCH;
    LOG(INFO) << "Git commit:" << GIT_COMMIT_HASH;
#endif
    LOG(INFO) << "OS:" << SysInfo::operatingSystemName()
              << "(version:" << SysInfo::operatingSystemVersion()
              <<  "arch:" << SysInfo::operatingSystemArchitecture() << ")";
    LOG(INFO) << "Qt version:" << QT_VERSION_STR;
#if defined(Q_OS_ANDROID)
    LOG(INFO) << "Command line:" << application.arguments();
#else
    LOG(INFO) << "Command line:" << redactedArguments(application.arguments());
#endif // defined(Q_OS_ANDROID)

    if (application.isMigrationFailed())
    {
        const QString message = QApplication::translate(
            "Client", "Unable to move the address book into the new format. The old address book is not "
                      "changed, and the next start tries again. The details are in the log.");

#if defined(Q_OS_ANDROID)
        QWidget window;
        window.showMaximized();
        MessageDialog::info(&window, QApplication::translate("Client", "Aspia Client"), message);
#else
        MsgBox::warning(nullptr, message);
#endif // defined(Q_OS_ANDROID)
        return 1;
    }

#if defined(Q_OS_ANDROID)
    AndroidMainWindow main_window;
    main_window.show();

    return application.exec();
#else
    QCommandLineParser parser;
    parser.setApplicationDescription(QApplication::translate("Client", "Aspia Client"));
    parser.addHelpOption();
    parser.addVersionOption();

    // The names of 3.x and of 2.7 together, the help shows all of them.
    for (size_t i = 0; i < kCommandLineOptionsCount; ++i)
    {
        const CommandLineOptionSpec& spec = kCommandLineOptions[i];
        const QString description = QApplication::translate("Client", spec.description);

        if (qstrlen(spec.value_name) == 0)
            parser.addOption(QCommandLineOption(QString::fromLatin1(spec.name), description));
        else
            parser.addOption(QCommandLineOption(QString::fromLatin1(spec.name), description, QString::fromLatin1(spec.value_name)));
    }

    parser.process(application);

    const CommandLineConnection connection = resolveConnection(valuesOf(parser));
    if (!connection.valid)
    {
        QCommandLineParser::showMessageAndExit(QCommandLineParser::MessageType::Error,
            QString::fromStdString(connection.error) + '\n', 1);
    }

    for (const std::string& warning : connection.warnings)
    {
        LOG(WARNING) << QString::fromStdString(warning);
        fprintf(stderr, "Warning: %s\n", warning.c_str());
    }

    if (parser.isSet(QStringLiteral("select-database")) && connection.requested)
    {
        QCommandLineParser::showMessageAndExit(QCommandLineParser::MessageType::Error,
            QApplication::translate("Client", "Options --select-database and --connect cannot be used together.") +
            '\n', 1);
    }

    if (connection.requested)
    {
        const proto::peer::SessionType session_type = connection.session_type.has_value() ?
            toSessionType(*connection.session_type) : UserSettings().sessionType();
        const QString address = QString::fromStdString(connection.address);

        HostConfig host;
        if (connection.is_host_id)
            host = HostConfig::forRouterHost(stringToHostId(address), QString());
        else
            host.setAddress(address);

        host.setName(QString::fromStdString(connection.window_title));
        host.setUsername(QString::fromStdString(connection.username));

        switch (connection.password_source)
        {
            case CommandLinePassword::STANDARD_INPUT:
                host.setPassword(readPassword());
                break;

            case CommandLinePassword::PLAIN_ARGUMENT:
                host.setPassword(SecureString::fromUtf8(SecureByteArray(connection.password.data(),
                                                                         static_cast<qsizetype>(connection.password.size()))));
                break;

            case CommandLinePassword::NOT_SET:
                break;
        }

        // The credentials of the command line replace the saved ones of the address book. Without them the
        // behavior is the same as before: saved credentials, the dialog, the one-time password.
        host.setExplicitCredentials(connection.hasCredentials());

        const QString display_name = QString::fromStdString(connection.display_name);

        if (connection.is_host_id)
            return connectByHostId(application, host, display_name, session_type, connection.desktop);

        return connectByHostAddress(application, host, display_name, session_type, connection.desktop);
    }

    // On a failure the user has been told and no database was created, so the window below offers to
    // make one with a password of the user's own.
    prepareFirstStart();

    const QList<Database::Info> databases = Database::list();
    Database::ensureDefaultId(databases);

    if (parser.isSet(QStringLiteral("select-database")) || !openOnlyDatabase(databases))
    {
        if (AppLock::unlock(true) != AppLock::Result::UNLOCKED)
            return 0;
    }

    Database& db = Database::instance();

    application.setInstanceKey(db.guid());

    if (application.isRunning())
    {
        LOG(INFO) << "Another instance has opened the database, activating its window";
        application.activateWindow();
        return 0;
    }

    application.loadSettings(Application::Mode::STATIONARY);

    UserSettings().setLastDatabase(db.guid());

    if (!DatabaseMigration::finish(db, DatabaseMigration::oldFilePath()))
        LOG(ERROR) << "Unable to move the router of the old address book, the next start tries again";

    backupOnStartup();

    std::unique_ptr<MainWindow> main_window;

    // The lock destroys the window with everything it shows, and the unlock creates a new one.
    std::function<void()> create_main_window = [&]()
    {
        main_window = std::make_unique<MainWindow>();

        QObject::connect(&application, &Application::sig_windowActivated,
                         main_window.get(), &MainWindow::showAndActivate);
        QObject::connect(main_window.get(), &MainWindow::sig_lockRequested, &application, [&]()
        {
            // Until the new window there is no window on the screen, and closing the unlock dialog
            // would otherwise quit the application.
            const bool quit_on_last_window_closed = QApplication::quitOnLastWindowClosed();
            QApplication::setQuitOnLastWindowClosed(false);

            main_window.reset();

            if (AppLock::unlock(false) != AppLock::Result::UNLOCKED)
            {
                QApplication::quit();
                return;
            }

            create_main_window();
            QApplication::setQuitOnLastWindowClosed(quit_on_last_window_closed);
        }, Qt::QueuedConnection);
        QObject::connect(main_window.get(), &MainWindow::sig_changeDatabaseRequested, &application, [&]()
        {
            main_window.reset();
            application.setInstanceKey(QString());

            if (!QProcess::startDetached(QApplication::applicationFilePath(), { "--select-database" }))
                LOG(ERROR) << "Unable to start the database selection";

            QApplication::quit();
        }, Qt::QueuedConnection);

        main_window->show();
        main_window->activateWindow();
    };

    create_main_window();
    return application.exec();
#endif // defined(Q_OS_ANDROID)
}
