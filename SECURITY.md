# Security policy

Logline is open source under the Apache License 2.0, and its source is
public at <https://github.com/Wimanaconda/logline>. If you find a vulnerability in the engine, the agent or the installer,
please tell us privately first, so a fix can reach users before the
details do.

## Supported versions

The latest minor release gets security fixes, as a patch release (for
example 1.5.1 on 1.5). An older minor release may get one when the
issue is serious and an upgrade is hard; the release notes say so.
Upgrade to the latest release first if you can: the engine's update
banner and `logline upgrade` take you there.

## How to report

Open a private ticket in the Logline Discord server: join it from
<https://logline.cloud/security>, go to #open-a-ticket, choose **Report
an issue** (or type `/ticket`) and start the title with "Security". A
ticket is a channel only you and the maintainers can see, and the answer
comes there. Without Discord, sign in at <https://logline.cloud/contact>
and write to the maintainers with a subject starting "Security": it
becomes a support case only your account and the maintainers read.
Please do not open a public issue or pull request on GitHub, post in the
Discord server's public channels or publish details before we have
answered.

Include what you can of:

- the version (`logline version`) and how it is installed (one host, a
  cluster, the agent on which system);
- what an attacker needs (an account and its role, a token, network
  access to which port, nothing) and what they get;
- the steps or a proof of concept, and any logs or requests;
- whether you want to be named in the release notes.

## What to expect

- An answer saying we have it, usually within a few working days.
- Our assessment and plan once we have reproduced it, and news as the
  fix moves.
- Coordinated disclosure: we aim to release a fix within 90 days of the
  report and publish the details with it, sooner when we can, and agree
  any change to that with you.
- Credit in the release notes if you want it. There is no paid bug
  bounty.

## Good-faith research

We will not take legal action against research done in good faith that
follows this policy: testing only against your own installation, not
against other people's hosts, data or accounts, or the logline.cloud
website and its services beyond what a normal account does; not
degrading service for others; not keeping or sharing data that is not
yours; and giving us a reasonable time to fix the issue before telling
anyone else.

## More

How Logline is built to be safe, what it protects and from whom, is in
[docs/SECURITY.md](docs/SECURITY.md); the scans run on every change in
[docs/SECURITY-SCANNING.md](docs/SECURITY-SCANNING.md).
