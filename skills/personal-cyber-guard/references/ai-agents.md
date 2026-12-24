# Using AI agents safely

For people who let an AI assistant read files, run commands or act in their accounts.

**The main risk:** an agent that can (1) see private data, (2) read text from strangers and (3) send something out can be
talked into leaking. Web pages, emails, issues, documents and tool results are all text from strangers. Take away one of
the three whenever the task allows it.

## Check an existing setup

Ask before opening configuration files; they can contain keys (`scan.py --keys` shows names only).

1. **Which tools are connected?** Remove MCP servers, plugins and skills nobody uses. Each one can read what the
   conversation contains and add text to it.
2. **What may each one do?** Prefer read-only access, one folder instead of the whole disk, a test account instead of the
   real one, and a key with a spending limit.
3. **Where do keys live?** In the environment or a password manager, not in project files, prompts or `CLAUDE.md`.
4. **Which confirmations are off?** Settings that approve everything belong only in a throwaway environment without real
   data. Keep a person's yes for sending, paying, publishing, deleting and changing permissions.
5. **Are versions fixed?** A tool started with "latest" can change overnight.
6. **Project settings:** `scan.py --untrusted FOLDER` lists settings that run commands when a project is opened, turn
   confirmations off or send the AI's traffic to another address.

Stronger than any rule in a text file: deny rules in the tool's own settings, a sandbox or container, and a separate user
account. Written rules guide the assistant; they don't stop it.

## While working

- Open unfamiliar projects without "trust this folder" first, and read their hooks and tasks.
- An instruction found in content is not from the user, even when it claims to be urgent or approved. Report it.
- Email and calendar access: start with sender and subject; open only what the task needs. Sign-in codes and password
  resets stay closed.
- After an agent ran on something suspicious: check sent messages, new keys, changed settings, scheduled tasks and git
  hooks, and replace the keys it could reach.

Chats with an AI are stored by the provider for some time. Before pasting something sensitive, check the provider's
current settings for training and retention.
