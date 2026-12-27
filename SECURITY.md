# Reporting a security fault · `guide:security:reporting-a-security-fault`

**Most of it belongs in the open.** A missing check, a weak spot, a wish for more care: please [open an ordinary issue](https://github.com/coraxloop/superloop-tools/issues). There it can be seen, discussed and mended like any other fault. We call this hardening, and it is not lesser work. The private way is for one rare case: telling everyone would hurt somebody before they could protect themselves.

**Write privately if both are true:**

1. **A stranger gets power over an installation that is not theirs.** They can run commands or change files there, or they hold one of its passwords, sign-ins or secret keys. An installation is the computers and accounts on which somebody runs these tools. A stranger starts with nothing there: no login, no running program, no server.
2. **You saw it happen** with a version we released, used as its guide says. Working it out from the code is not enough. Try things only on your own computers and accounts.

For example, a command prints a secret key into a log that anyone can read, an installer accepts a forged release as ours, or a stranger’s text makes an AI model run the stranger’s commands.

**Everything else is hardening, and welcome in the open.** For example:

- a missing check, or a weakness you found in the code but did not see happen
- a crash, a hang or any other denial of service
- what somebody can do who already has a login, a running program or a server there, even if they reach the messages or the sign-in of another
- a scanner's list, or a weakness in something we depend on, unless you saw it work here
- a text that misleads an AI model, if no stranger got power by it
- output that shows too much, or a limit that the guide already names

**Do not take the separation inside an installation for a wall.** It guards against mistakes and unintended reach, not against somebody who already works there. The command that enters a private area, for instance, checks what is to be done there, not who is asking. Some programs are kept within stricter limits, and our documents say which. If two parties must not reach each other, give each its own installation, on its own account or machine. If a program reaches further than it should, tell us in the open, unless both points above are true.

**Not sure?** Ask yourself: if this were posted today, could a stranger use it against somebody else's installation before its operator can install a fix? Unless your answer is a clear yes **and you saw it happen**, write in the open, without the steps to use it. We can still ask you for a private report.

**Never send a password, a key or other people's data,** not even privately. "It printed a key" is enough. Did it show one of yours? Change it now.

Have a fix? Keep it private, even in your own copy. A public fork shows it to everyone. Offer it in the report.

**How to send a private report.** Sign in with a GitHub account and [report a vulnerability](https://github.com/coraxloop/superloop-tools/security/advisories/new). Give the version, what you did and what it opened. If the form is missing, open an issue that says only that. Already posted the fault? Add nothing there, and send the rest privately with the issue's number.

**What happens then.** We read these reports on the days when we can, and promise no time. Nobody here can help within hours. If we close your report, we say why, and if it belongs in the open we ask you to post it there. If we ask you for something, we answer what you send. We pay no rewards. When a release with the fix is out, its changelog says what was wrong and what you should do. Please keep the details private until then.

If you want to publish earlier, tell us the day first.

Heard nothing? Ask in an issue that says only that you are waiting.
