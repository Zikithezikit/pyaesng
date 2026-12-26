# Security policy

A bug in pyaesng can make data unreadable, or readable for the wrong people.
Please report anything that looks like one in private.

## Supported versions

The latest release gets security fixes.

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting, under "Report a vulnerability" in the Security tab:

> <https://github.com/Zikithezikit/pyaesng/security/advisories/new>

Please include the affected version, the Python version, a minimal script that
shows the problem with a freshly generated key, and a suggested fix if you
have one. Do not send real keys or real data.

You should get an answer within a few days. The advisory is published together
with the fix, and credits you if you want.

## Scope

In scope: the published `pyaesng` package and everything under `src/`. That
covers output that differs from FIPS 197, SP 800-38A or SP 800-38D, a forged
AES-GCM message that is accepted, output that differs from pyaes 1.6.1 outside
the changes listed in the changelog, key bytes, plaintext or keystream that
end up in an exception or a `repr`, input that crashes or hangs the package,
and the build and release pipeline.

Out of scope: timing and cache side channels, a known limit of AES in pure
Python that the wiki describes at
<https://github.com/Zikithezikit/pyaesng/wiki/Security>; the missing integrity
of every mode but GCM (CBC, CTR, CFB, OFB, ECB and IGE do not detect changed
ciphertext); misuse such as a reused IV or counter, or one mode object used for
both directions; and bugs in pyaes itself or in software that imports pyaesng.
