# personal-cyber-guard

**Your AI agent can't leak what it never sees, and can't send what you didn't approve.**

[Türkçe](README.tr.md)

Coding agents read files, run commands and call online services on their own. One `cat app.log` puts a key into the
conversation; one web search carries your customer's phone number to someone else's server. This Claude Code plugin checks
both directions, on your computer.

```text
You      Read app.log and quote the line.
Claude   start ok token [REDACTED: API_KEY] end

You      Read .env
guard    Stopped: .env can contain secrets, so its content stays out of the conversation.

Claude   (searches the web with your home address in the query)
guard    Stopped: this would send MY_HOME_ADDRESS to a website.
```

## Install

```
/plugin install personal-cyber-guard --marketplace lutfiulger/personal-cyber-guard
```

Then restart Claude Code. You need Python 3.9 or newer; on Windows also [Git for Windows](https://git-scm.com/downloads/win).
There is nothing else to install.

**Add your own details (recommended).** Ask Claude to "create my guard profile", then open the file it names and type in
your name, address and numbers yourself. The file stays on your computer.

## What it does

| | Secrets | Personal data |
|---|---|---|
| Your message | stopped | – |
| Files like `.env` and private keys | not opened | – |
| Results of commands, files and tools | masked before Claude sees them | – |
| Web requests, searches, MCP tools, `curl`, `gh` … | stopped | you are asked |
| Files sent by those tools, including Word and Excel | stopped | you are asked |
| Commands that run code straight from the internet | you are asked | you are asked |
| `git push` to a public place ([optional](skills/personal-cyber-guard/references/guard.md#before-a-push)) | stopped | stopped |

**Secrets:** keys and tokens of common services, passwords, private keys, connection strings, wallet phrases.
**Personal data:** IBAN, payment cards, identity numbers (Türkiye, US, UK, Spain, Italy, Brazil, and others next to words
like "passport"), birth date, health, home address, email, phone, photo location, and **your own terms**, found even with
other spelling, accents, encoding or line breaks. Numbers with a check digit are verified, so random digits rarely alarm.

It also warns Claude about invisible text and "ignore your instructions" tricks in web pages and tool results.

## It also helps people

The plugin includes a skill for everyday problems. No security knowledge needed.

| Ask | You get |
|---|---|
| "Is this text from my bank real?" | Warning signs and how to verify |
| "I clicked the link and typed my password" | The first steps, in order |
| "Is this extension / repo / skill safe to install?" | A review without running it |
| "Is there a virus on my computer?" | What to look at, step by step |
| "What can strangers find about me?" | Searches to run and what to remove first |
| "Is my AI agent set up safely?" | Tools, permissions and keys to fix |
| "How do I protect my repo / my small business?" | A short list in the right order |
| "How do I secure my accounts?" | Your next three steps |
| "Remove personal data from this file" | A masked copy; the original stays as it is |

## Use the scripts alone

```sh
python skills/personal-cyber-guard/scripts/scan.py my-folder          # what is in here?
python skills/personal-cyber-guard/scripts/scan.py --redact a.log     # masked copy
python skills/personal-cyber-guard/scripts/scan.py --untrusted repo   # before you install: hidden text, code that runs by itself
python skills/personal-cyber-guard/scripts/message.py mail.eml        # who sent it, where do the links really go?
```

The scanner never prints the values it finds. It also reports tracked changes, comments and hidden sheets in office
files. Exit code: 0 nothing found, 1 findings, 2 something could not be checked.

## Limits

- **It is a seat belt, not a wall.** It knows patterns and your own terms. A secret in an unusual format, a script that
  reads a file by itself, or data sent letter by letter can get through.
- It does not read pictures and reads PDFs only partly; it tells you when it could not check something.
- It protects Claude Code, not your whole device. It is not an antivirus.
- What Claude reads is processed by your AI provider. The guard masks secrets there, not personal data.
- Claude can be wrong. If money or safety is at stake, contact your bank, the police or a professional.

If the check before an action crashes, the action is stopped. If masking a result crashes, Claude sees that result as it
is, with an error message.

## Private by design

No network access, no telemetry, no dependencies. It is plain Python that you can read in one sitting. The optional push
check asks GitHub's own `gh` tool whether a repository is private.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New token formats, identity numbers of your country and false alarms are the most
useful reports. Found a way around it? See [SECURITY.md](SECURITY.md).

[MIT License](LICENSE)
