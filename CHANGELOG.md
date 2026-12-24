# Changelog

## 1.0.0 (not released yet)

- New: Claude Code plugin. Hooks stop secrets in messages, secret files and outgoing requests, mask secrets in tool
  results, ask before personal data leaves and warn about hidden text.
- New: optional git push check, personal profile (`--init-profile`), masked copies (`--redact`), setting names without
  values (`--keys`), search for hidden orders (`--untrusted`).
- New: Word, Excel, PowerPoint and OpenDocument files are read; photo location is reported.
- New: guides for working with personal data and for the guard.
- More types of keys, identity numbers and personal data; fewer false alarms on code and hashes.
- Changed: findings show `level=block`, `ask` or `note`. The label from the profile is no longer printed.
