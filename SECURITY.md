# Security policy

Plico has not been independently audited, and it is not a qualified timestamp
service. Read the [known limitations](docs/details.md#known-limitations) before relying
on it for anything that matters.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, using the "Report a
vulnerability" button under the repository's **Security** tab. Do not open a
public issue.

Include the affected version (`plico --version`, or the bottom left of the
window) or commit, what an attacker needs, and steps to
reproduce.
There is no guaranteed response time.

## Supported versions

Security fixes go into the latest release. Older releases are not patched
separately: upgrade to the latest.

## Already known

The limitations listed in the [README](docs/details.md#known-limitations) are known,
including that revocation evidence comes from OCSP only (no CRLs), can be missing
for a certificate, and may predate the stamp until `plico upgrade`.
