# Security

Croatian original: [SECURITY.md](SECURITY.md); where the two differ, the
Croatian text is the reference.

syncnet is alpha. No external security review has been done, so do not rely
on this code for anything that has to be secure.

## Supported versions

There are no releases. Only the `main` branch is supported, and fixes go
only into it.

## Reporting a vulnerability

Do not report a vulnerability in a public issue. Report it through GitHub's
private vulnerability reporting on this repository: the **Security** tab,
then **Report a vulnerability**.

In the report, say what you found, how to reproduce it and on which commit.
The report is visible only to you and the repository maintainers until it
is published.

## What the library protects

What syncnet protects, from whom, and what it does not protect is in the
[threat model](docs/THREAT-MODEL.md).

## Fuzz tests

List of targets and running time: rust/fuzz/README.md.
