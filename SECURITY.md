# Security policy

Plico is experimental and has not been audited. Do not use it to protect
anything that matters.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, using the "Report a
vulnerability" button under the repository's **Security** tab. Do not open a
public issue.

Include the affected commit, what an attacker needs, and steps to reproduce.
There is no guaranteed response time.

## Supported versions

Only the latest commit on `main`.

## Already known

The limitations listed in the [README](README.md#known-limitations) are known,
including that revocation evidence covers only the signer certificate and may
predate the stamp (see the README).
