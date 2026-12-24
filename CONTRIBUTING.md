# Contributing

Most useful: a token format we miss, an identity number of your country, a false alarm, a new scam pattern.

- **Made-up data only**, in issues too. Build keys in pieces (`"ghp_" + "a1B2c" * 8`) so that secret scanners stay quiet.
- Add a test that fails without your change. For a new rule, also add a line that looks similar and must *not* alarm.
- Standard library only, Python 3.9 or newer, no network access.
- Write your own rule from the provider's documentation. Don't paste rules or text from projects with another licence.
- Never print or log a matched value.
- No complete attack commands in rules, tests or guides: antivirus programs react to them. Describe them in words.

```sh
python -m unittest discover tests
claude plugin validate .
```

| File (`skills/personal-cyber-guard/scripts/`) | Job |
|---|---|
| `detectors.py` | rules, masking, your own terms |
| `files.py` | turns files into text |
| `scan.py` | command line |
| `risks.py` | code and settings that run by themselves (`--untrusted`) |
| `message.py` | sender and links of a message |
| `hook.py` | Claude Code hooks |
| `pre_push.py` | git push check |
