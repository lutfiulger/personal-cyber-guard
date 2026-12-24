# The guard (Claude Code plugin)

The plugin adds hooks, so the checks run even if nobody thinks of them. Copying only the skill folder does not.

| When | What it does |
|---|---|
| The user sends a message with a password or key | Stops it |
| Claude opens `.env`, a private key or another secret file | Stops it |
| A tool result contains a password or key | Masks the value before Claude sees it |
| A web page or tool result contains hidden text or orders to an AI | Warns Claude |
| A web request, search, MCP tool or sending command contains a secret or a "never" term | Stops it |
| The same contains personal data, a picture or a PDF | Asks the user |
| A command runs code straight from the internet or hides what it runs | Asks the user |

## If it stops you

- **Don't look for another route**: no encoding, splitting, renaming, other tool or other shell. Tell the user what was
  stopped and why.
- Need the setting names in an `.env` file? `scan.py --keys FILE` prints names without values.
- Does a program need the secret? Let the program read it from its environment. Claude doesn't need to see it.
- A `[REDACTED: …]` mark means the real value is still in the file. Never write the mark back over it.
- Is it a false alarm? Say so. The user decides whether to add the text to `allow`.

## Your own terms

`scan.py --init-profile` creates `~/.personal-cyber-guard/profile.json`. The **user** fills it in with a text editor;
don't ask for the values and don't open the file.

```json
{
  "entries": [
    {"type": "MY_NAME", "level": "ask", "match": "text", "values": ["Jane Example"]},
    {"type": "MY_PHONE", "level": "never", "match": "digits", "values": ["555 010 2030"]}
  ],
  "allow": ["hello@my-public-address.example"],
  "trusted_tools": ["mcp__my-local-server__*"],
  "disable": []
}
```

- `level`: `never` is stopped, `ask` asks each time, `public` is ignored.
- `match`: `text` ignores case, accents and separators; `digits` compares numbers only.
- `allow`: text that is already public. `trusted_tools`: tools that keep data on this computer.
- `disable`: switch parts off with `prompt`, `read`, `redact`, `send` or `run`.

## Before a push

`python <this skill's folder>/scripts/pre_push.py --install`, run inside a repository, checks every new commit before it
goes to a place that is not known to be private. If it stops, show the list to the user. Use the approval code only after
they have seen that list and agreed; "push it" alone is not that.

## What it cannot do

It is a seat belt, not a wall. It sees known patterns and the user's own terms. It can miss a secret with an unusual
format, a file that a script reads on its own, or data that leaves letter by letter. It does not read pictures, reads PDFs only partly,
and it does not cover other programs. A stopped message can still be in local history files.
