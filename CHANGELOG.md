# Changelog

## 1.0.0 (not released yet)

- New: Claude Code plugin. Hooks stop secrets in messages, secret files and outgoing requests, mask secrets in tool
  results, ask before personal data leaves and warn about hidden text.
- New: optional git push check, personal profile (`--init-profile`), masked copies (`--redact`), setting names without
  values (`--keys`), search for hidden orders (`--untrusted`).
- New: Word, Excel, PowerPoint and OpenDocument files are read; photo location is reported.
- New: `message.py` shows who sent an email and where its links really go, without opening them.
- New: `--untrusted` also marks code and settings that run by themselves, risky GitHub Actions, browser extensions with
  far-reaching rights, macros and active PDFs. The guard asks before a command runs code straight from the internet.
- New: tracked changes, comments and hidden sheets in office files are reported; PDFs are read partly.
- New: guides for personal data, the guard, AI agents, checking a device, the public footprint, own projects and small
  businesses. More scam types and emergencies in the existing ones.
- New: findings need evidence. Reports keep apart what was found, what is suspected, what was looked at and what is not
  known.
- More types of keys, identity numbers and personal data; fewer false alarms on code and hashes.
- Changed: findings show `level=block`, `ask` or `note`. The label from the profile is no longer printed.
