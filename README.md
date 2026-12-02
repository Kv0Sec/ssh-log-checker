# SSH Log Checker

A lightweight Python CLI for reviewing OpenSSH server authentication logs. It counts failed and successful logins, ranks source IPs by failed logins, and flags successful logins that follow repeated failures.

## Quick start

Requires Python 3. No third-party packages. From the project folder, run:

```sh
python3 main.py examples/ssh.log
```

```text
Failed logins: 4
Successful logins: 2

Top source IPs by failed logins
  192.0.2.10 — 3
  198.51.100.20 — 1

Activity to review: 1
  Line 5 — suporte (192.0.2.10) logged in after 3 failures.
```

## Use your own logs

The tool processes text locally. It takes a file path or reads standard input when the path is `-`.

### Read an exported log

Point it at an OpenSSH server log you have access to, including a copy exported from another machine:

```sh
python3 main.py "/path/to/ssh.log"
```

### Read the local authentication log

If your system writes authentication events to `/var/log/auth.log` and your user can read it, run:

```sh
python3 main.py /var/log/auth.log
```

### Read the systemd journal

On the machine hosting the SSH server, use its SSH unit name. Try `sshd.service` if your system uses that instead of `ssh.service`.

```sh
journalctl -u ssh.service --since today --no-pager | python3 main.py -
```

If access to the journal is restricted, use an authorized account or, if permitted, put `sudo` before `journalctl` to elevate only the log reader. To check what the journal actually returned, run the command without the pipe. The [journalctl manual](https://manpages.debian.org/unstable/systemd/journalctl.1.en.html) describes the filters and journal access.

## How to read the report

The input must contain OpenSSH server messages such as `sshd[123]: Failed password …` or `sshd-session[123]: Accepted publickey …`. The tool supports IPv4 and IPv6 source addresses and skips unrelated lines.

A successful login is flagged when at least three failures for the same username and source IP appear earlier in the input, since the previous success for that pair or the beginning of the input. Use chronological input. The tool does not apply a time window. A flag is a reason to review the activity and can also result from legitimate retries.

If the report says no supported events were found, check that your file or journal query contains OpenSSH **server** authentication messages. Running the demo is a quick way to check that the tool itself works.

Use the synthetic example when sharing a report or opening an issue. Real logs may contain usernames and IP addresses.
