# Small business and associations

For teams without an IT department. Ask how many people, which services, and who has the admin passwords. Then give the
next three steps, not the whole page.

## In this order

1. **Money rule.** New or changed bank details, urgent transfers, gift cards: always a call back on a number known before,
   and a second person above an agreed amount. Nobody gets in trouble for checking, not even with the boss.
2. **Email and admin accounts.** Two-step verification for everyone, passkeys or security keys for admins. Admin accounts
   are separate from daily ones. At least two people can get in, in case one is unreachable.
3. **Backups that an attacker cannot delete.** One copy offline or locked against changes, with its own sign-in. Restore
   something every few months; note how long it takes.
4. **People leaving.** On the last day: accounts, shared passwords, devices, keys, forwarding rules, social media.
5. **Updates** for computers, router, website and plugins. One name is responsible for each.
6. **Own domain.** SPF, DKIM and DMARC make it harder to send mail in the company's name. Start DMARC with reports only
   (`p=none`), fix legitimate senders, then tighten. Renew the domain automatically.
7. **Remote access.** No remote desktop open to the internet. Use a VPN or the provider's secure access.
8. **Data.** List where customer data is, delete what is no longer needed, share by link with an end date rather than by
   attachment.
9. **Tripwire (optional).** A decoy file or key that sends an alert when someone opens it, for example from
   canarytokens.org. Tell nobody outside the owners, and never put real data into it.

## One page for emergencies, printed

Who decides, who to call (bank, IT help, insurer, police, data protection authority, lawyer), where the backups are, how
the team communicates if email is down. Look numbers up on official sites, not from memory.

First hour of an incident: disconnect affected devices but keep them, save logs and messages, change admin passwords from
a clean device, write down times. Other people's data affected? See "Afterwards" in `incident-response.md`.

Practise once a year with a simple question: "The accounting computer shows a ransom note. What do we do now?"

Which laws and deadlines apply depends on country and sector. Point to the official authority or a lawyer rather than
guessing.
