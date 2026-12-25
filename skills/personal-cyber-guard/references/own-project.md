# Protect a project you publish

For people who run a repository, a website or a small app. This is a first pass, not a security audit; say so.

## Order of work

1. **Secrets.** `scan.py` on the folder, and the push check from `guard.md` for the history. A key that was ever public is
   replaced first; cleaning the history comes later and does not make the old key safe.
2. **Who can change it?** Two-step verification for everyone with access, former members removed, a protected main branch.
   On GitHub also turn on secret scanning with push protection and private vulnerability reporting.
3. **Dependencies.** Commit the lock file, install from it, and turn on update alerts. Before adding a package, check
   the exact name, its age, who published the newest version and whether it runs code on install. Wait a few days with
   brand-new versions unless they fix a hole: hijacked releases are usually found quickly.
4. **GitHub Actions.** `scan.py --untrusted .` marks the common mistakes:
   - `VERSION_NOT_FIXED`: a tag can be moved. Use the full commit ID, with the version as a comment.
   - `STRANGERS_CAN_RUN_CODE`: titles, branch names and comments inside `run:` become commands. Pass them through `env:`
     and quote the variable. Never check out a stranger's code in a `pull_request_target` job.
   - Not marked, check by hand: `permissions:` as small as possible, no secrets in jobs that run code from pull requests.
5. **The app itself.** Look for these first, because they do the most damage:
   - Can a signed-in user open someone else's record by changing a number in the address?
   - Is every permission checked on the server, not only hidden in the page?
   - Does user input reach a database query, a command, a file path or a page without being handled?
   - Are database rules closed by default? Is the admin page or a test copy open to everyone?
   - Do logs and error pages show passwords, tokens or personal data?
6. **Recovery.** A backup that was restored once, and a note on who does what if a key leaks.

**Before you report a hole,** follow the path in the code: where the input comes in, what should have stopped it, where it
does damage. If you can name all three with file and line, it is a finding. If one is missing, it is a suspicion. Show it
by reading or with a harmless test on a local copy with made-up data, never by attacking the live site.

Test only what the user owns or has written permission for. For anything that handles payments, health or many people's
data, recommend a professional review.

## A compromised package

1. Stop installing and building. Find the exact version in the lock file and check dates against the official notice.
2. If it ran, treat every key on that computer or build server as stolen and replace them from a clean one.
3. Go back to a known good version, clear the package cache, then look for new keys, workflows and releases that nobody
   on the team made.
4. Tell the people who use the project what happened and which versions are affected.
