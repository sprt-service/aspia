# Command line of the client

The client accepts the options of Aspia 3.x and the options of Aspia 2.7 together. `--help` lists both sets of
names, `--version` prints the real version of the build.

```
client --address <host ID | address> [--port <port>] [--username <name>]
       [--password-stdin | --password <password>] [--session-type <type>]
       [--name <title> | --window-title <title>] [--display-name <name>]
```

| Option | Meaning |
| --- | --- |
| `--address`, `--connect` | The ID of the host (digits, the router is used) or the address of the host. Same option under two names; giving both is an error (ambiguous). |
| `--port` | Port for the connection by address, when the address has none. The port in the address (`host:8051`, `[::1]:8051`) wins. Ignored with a host ID. |
| `--username` | User name. Allowed with a host ID and with an address. |
| `--password-stdin` | Reads the password from the first line of the standard input. **Recommended.** |
| `--password` | Password in the command line (Aspia 2.7). Used together with `--password-stdin` is an error. |
| `--session-type` | `desktop`, `file_transfer`, `system_info`, `chat`, `terminal` (3.x) or `desktop-manage`, `desktop-view`, `file-transfer`, `system-info`, `text-chat` (2.7). Without it, the session of the settings. |
| `--name`, `--window-title` | The name of the host in the titles of the windows. |
| `--display-name` | The name shown to the host. |
| `--audio`, `--cursor-shape`, `--cursor-position`, `--clipboard`, `--desktop-effects`, `--desktop-wallpaper`, `--lock-at-disconnect`, `--block-remote-input` | `0` or `1`; change the settings of the desktop session for this start only. |

## Credentials

Credentials of the command line (`--username`, `--password`, `--password-stdin`) win over the credentials saved in
the address book. What the command line does not give is asked in the dialog. Without them nothing changed: saved
credentials, then the dialog, then the one-time password `#<id>`.

## Safety of the password

* A password in the command line (`--password`) is **visible to the other processes of the computer and stays in the
  history of the shell**. Use `--password-stdin`:
  `echo %PASSWORD% | client --address 1 --username u --password-stdin` (the variable is set by the caller; do not
  write the password into scripts).
* The client never writes the value into its log, into its messages, or into its warnings. The command line in the
  log shows `***` instead of the values of `--password` and `--router-password`.
* The client warns on the standard error and in the log each time `--password` is used.
* The arguments stay visible in the list of processes while the client runs; the client cannot hide them.

## Limits

* `--session-type desktop-view` opens the ordinary desktop session. The client has no view-only mode, and the input
  is **not** blocked. A warning says so.
* `--codec`, `--color-depth`, `--compress-ratio`, `--font-smoothing`, `--clear-clipboard`: the values are checked as
  in 2.7 and then ignored with a warning; 3.x has no such settings.
* `--router-address`, `--router-port`, `--router-username`, `--router-password`: accepted and ignored with a warning.
  The router of a connection by ID is the one of the address book: it keeps the key of the router, the token of the
  device and the second factor, which the command line cannot carry. To use another router, add it to the address
  book of the client.
* The network protocol and the data formats are not changed.
