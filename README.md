# personal-cyber-guard

[Türkçe](README.tr.md)

An open source skill for Claude that helps everyday people deal with cyber attacks and avoid leaking their own data. No
security knowledge needed.

| Ask | What it does |
|---|---|
| "Is this text from my bank real?" | Looks for scam signs and tells you how to verify |
| "I clicked the link and typed my password" | Gives you the first steps, in order |
| "Is this extension / repo / skill safe to install?" | Reads it without running it and gives a recommendation |
| "How do I secure my accounts?" | Picks your next three steps |
| "Check this before I post it" | Finds passwords, keys and personal data |

## Install

Claude Code, for all your projects:

```sh
git clone https://github.com/lutfiulger/personal-cyber-guard
mkdir -p ~/.claude/skills
cp -r personal-cyber-guard/skills/personal-cyber-guard ~/.claude/skills/
```

## The scanner

It also works on its own. It needs Python 3.9 or newer and nothing else, runs offline, and never prints the values it
finds.

```sh
python skills/personal-cyber-guard/scripts/scan.py my-folder
```

To look for your own name, address or phone number, list them in a JSON file and add `--profile my-terms.json`. The format
is in `--help`. Keep that file out of any repo.

## Limits

- It is not an antivirus and does not watch your device.
- The scanner finds known patterns. It can miss things and raise false alarms, and it does not read images, PDFs, office
  files or git history.
- Claude can be wrong. If money or safety is at stake, contact your bank, the police or a professional.
- What you show Claude is processed by your AI provider. Never paste passwords or codes.

## Contributing

Issues and pull requests are welcome, especially new scam patterns and scanner fixes. Use made-up data only. Run the tests
with `python -m unittest discover tests`.

[MIT License](LICENSE)
