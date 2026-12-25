# Is something wrong with this device?

For "my computer is acting strange", "is there a virus?" or a routine check. If money, passwords or a stranger on the
screen are involved, go to `incident-response.md` first.

Slow, hot or full of ads usually has a harmless cause. Say so, and check instead of guessing.

## Look, don't change

Offer to look at these. Reading is fine after a yes; removing anything needs its own yes. Show the list in plain words and
explain only what stands out.

| Where | Windows | macOS | Linux |
|---|---|---|---|
| Built-in protection on and updated? | Windows Security | System Settings → Privacy & Security | updates of the distribution |
| Starts with the computer | Task Manager → Startup apps; Task Scheduler | General → Login Items & Extensions | `systemctl list-unit-files --state=enabled`, `crontab -l` |
| Recently installed | Settings → Apps, sorted by date | Applications, sorted by date | package manager history |
| Remote control tools nobody remembers | installed apps | installed apps; Privacy → Screen Recording, Accessibility | installed packages |
| Extra administrators or users | Settings → Accounts | Users & Groups | `getent group sudo wheel` |

In every browser: extensions, notification permissions, search engine, saved sign-ins.
On phones: unknown apps, apps with accessibility or device administrator rights, configuration or VPN profiles, app
installs from outside the store.

**Worth a closer look:** a program without a known publisher, started from a temporary or download folder, with a random
name or a name one letter away from a system file. Unknown is not the same as malicious: look the name up first.

## In the accounts

Often the device is clean and an account is not. Check signed-in devices, connected apps, recovery details, and in email
the **forwarding rules, filters and delegates**. A filter that hides messages from the bank is a strong sign.

## If something is found

1. Don't delete it yet. Note name, place and date; take a screenshot.
2. Run a full scan with the built-in protection, then an offline scan if the system offers one.
3. If it could have read passwords, change them **from another device** and sign out everywhere. Stolen sign-in sessions
   keep working after a password change until they are ended.
4. If it had control of the system, a clean reinstall is safer than removal. Bring back documents, not programs.

Report as in "Reporting a check" in `SKILL.md`. An unknown program is a suspicion until its publisher, place and behaviour
say more. A clean list is no proof.
