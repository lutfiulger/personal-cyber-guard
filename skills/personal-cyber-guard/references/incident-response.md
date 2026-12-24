# Something already happened

Give the first one or two steps immediately, then ask what you need to know. Don't blame the user: these attacks are
built to work on careful people.

If someone is in physical danger, or threatens to hurt themselves, local emergency services come first.

**Whenever you say "call the bank", say which number in the same sentence:** the one printed on the card or shown in the
official app. The number that called or texted may belong to the scammer. If the scammer is still on the line, hang up
first.

## First steps

**Typed a password into a fake page**
1. Open the real site by typing its address, change the password and sign out all other sessions.
2. Change it everywhere else it was used, starting with email.
3. Turn on two-step verification.

**Shared a one-time code or approved an unexpected sign-in**
Treat the account as taken over (below). If it was a bank code, first call the
bank on the number printed on the card and ask them to block the account and stop any transfers.

**Gave card or bank details, or sent money**
1. Call the bank on the number printed on the card or in its official app. Ask them to block the card and to stop or
   recall the payment. Speed decides whether money comes back.
2. Save receipts, account numbers and messages.
3. Expect "recovery agents" who promise to get the money back for a fee. That is a second scam.

**Opened a suspicious file or let someone control the device**
1. Disconnect it from the internet (Wi-Fi off, cable out).
2. From a **different, clean device**, change the email and bank passwords. On the infected one, the new passwords could
   be stolen as well.
3. Run a full scan with the system's own security tool. If someone had remote control, or a password stealer is likely,
   back up documents only and reinstall the system.

**Pasted a command from a web page, or a password stealer is likely**
1. Disconnect the device. Assume that saved passwords, open sign-ins and wallets were copied within a minute.
2. From a clean device: email first, then bank and the rest. New password **and** sign out all sessions, because stolen
   sessions work without a password.
3. Move crypto to a new wallet made on a clean device. Replace keys and tokens stored on the computer.
4. Reinstall the system. Use the old browser profile no more.

**An account was taken over**
1. Use the platform's official recovery page.
2. Once in: new password, sign out all sessions, then check what the attacker may have left behind: recovery email and
   phone, forwarding rules, connected apps, added devices.
3. Warn contacts through another channel. The attacker may be writing to them in the user's name.

**Files are locked and a ransom is demanded**
1. Disconnect the device and any backup drive. Power it off only if it cannot be disconnected.
2. Photograph the ransom note and keep the locked files.
3. Check nomoreransom.org for a free decryption tool. Paying does not guarantee the files come back.
4. For a business, bring in a professional before restoring anything.

**An API key or password was published**
1. Revoke or replace it first. Assume it was copied within minutes.
2. Check usage logs and billing.
3. Only then clean up the post or the git history.

**A package or tool the user installed turned out to be malicious**
Follow "A compromised package" in `own-project.md`.

**An AI agent did something it should not have**
1. Stop it and disconnect its tools. Keep the conversation and logs.
2. Check what it sent, changed and created, and replace the keys it could reach.
3. Find the text that steered it (page, email, file, tool description) and remove that source. Then `ai-agents.md`.

**Identity document or ID number leaked**
1. Tell the bank, and ask the credit agency of the country for a warning or freeze if it offers one.
2. Report it to the police; the report helps against contracts made in the user's name.
3. Watch for unknown accounts, loans, phone contracts and company registrations.

**Blackmail with private images**
1. Don't pay and don't send more; payment usually brings new demands.
2. Save the messages and profile details, then block and report the account.
3. StopNCII.org (adults) and takeitdown.ncmec.org (images taken under 18) can help stop the images spreading. They work
   from a fingerprint, so the images are not uploaded.
4. If the person is under 18, involve a trusted adult and the police. They are not in trouble.

**Phone lost or stolen**
1. Lock it with the official "find my device" service from another device.
2. Ask the operator to block the SIM, and tell the bank.
3. Change the email password.

## Afterwards

- Report it to the police or national cybercrime unit. Banks and insurers often ask for the report. Look up the official
  site for the user's country.
- If other people's data was exposed, the law may set a short deadline for notifying the authority (72 hours under GDPR).
  Suggest legal advice quickly.
- When things are calm, go through `account-hardening.md`.
