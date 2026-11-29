# Security policy

## Scope

`fermentanyl` is an educational and capture-the-flag toolkit. It intentionally
implements broken primitives and practical attacks against them. It is **not**
hardened for production cryptography, and its presence in an application should
not be read as a security guarantee.

The library does not process untrusted network input on its own; callers are
responsible for validating data before passing it to an attack or oracle.

## Supported versions

Security fixes are applied to the latest released version.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting:

<https://github.com/kiyowa-39/fermentanyl/security/advisories/new>

Include a minimal reproduction, the affected version, and the impact you
expect. Reports about a deliberate attack implementation (for example, that
`bleichenbacher_attack` can decrypt PKCS#1 v1.5 ciphertext) are out of scope;
reports about crashes, incorrect results, unsafe resource use, or packaging
problems are in scope.
