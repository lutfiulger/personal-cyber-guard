# Is this message, call or site real?

If the user already clicked, replied, paid or typed something in, switch to `incident-response.md`.

For a saved email (`.eml`) or text with links, this shows which site each link really belongs to. It runs offline and
opens nothing: `python <this skill's folder>/scripts/message.py FILE`. No warning from it is not proof. Don't ask the
user to paste links that contain personal codes; the site name is enough.

## Check

1. **What does it want?** Money, a code, a password, an install, remote access, or moving to another app. Most scams need
   one of these.
2. **How does it push?** Urgency, fear, secrecy, a prize, romance, or authority (bank, police, boss, courier).
3. **Where does it really come from?** Read a domain from the right, just before the first single slash:
   `yourbank.com.login-check.net/…` belongs to `login-check.net`. Look for swapped letters. Display names and caller IDs
   can be faked.
4. **Was it expected?** A real order, an existing contact, a known invoice. A familiar sender can also be a hacked
   account, and a familiar voice or video can be generated.
5. **Attachments and QR codes:** be wary of programs, scripts, archives with a password, and documents that ask to enable
   macros. A QR code is just a hidden link. A page that tells people to paste a command into their computer is an attack.

Good spelling and a padlock icon prove nothing.

## Tricks that work on careful people

- **"Prove you are human":** a page asks to press a key combination, paste something and press Enter. That runs a program
  the attacker put on the clipboard. No real check works this way.
- **A real sign-in page with a code:** the message gives a code to enter on the genuine site of Microsoft, Google or
  another service. It signs the *attacker's* device in. Enter such codes only for a sign-in the user started.
- **"Allow this app access":** a genuine permission page for an unknown app. Access stays even after a password change;
  remove it under connected apps.
- **Fake sign-in pages that pass the code on:** two-step codes typed there are used within seconds. Passkeys and security
  keys don't work on the wrong site, which is why they protect better.
- **Changed bank details:** a known supplier, a real conversation, only the account number is new. Their mailbox may be
  hacked. Call the number from an old invoice.
- **Cloned voice or video:** a relative in trouble, a boss in a call. Don't try to hear whether it is real; hang up and
  call back, or use a family code word.
- **Many sign-in requests in a row:** someone has the password. Decline all, then change the password.
- **Job, rental, investment and romance offers** that build trust for weeks, then need a fee, a deposit or an ID scan.

## Answer

Start with one verdict, then the two or three strongest reasons:
- **Very likely a scam:** don't reply, block, report it.
- **Can't tell:** treat it as a scam until verified.
- **No warning signs found:** still verify if money, codes or passwords are involved.

Then say how to verify: contact the organisation or person through a channel the user already trusts, such as the
official app, the number on the card, or a known phone number. Never use the details in the message.

For families and teams, suggest a rule: any urgent request for money gets a call back on a known number.
