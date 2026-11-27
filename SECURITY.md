# Security policy

Mandatary is a reference implementation of a security control. Reports of weaknesses in it are welcome and are treated as a priority.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting:

https://github.com/NoelKirthiraj/mandatary/security/advisories/new

Please do not open a public issue, pull request or discussion for a suspected vulnerability. Include the version or commit, the component affected, the steps to reproduce and what an attacker gains. A proof of concept against the development stack (`docker compose up`) is the most useful form.

You can expect an acknowledgement within five business days and an assessment within fifteen. Fixes are released as a new version with a GitHub security advisory that credits the reporter, unless they prefer otherwise. Please allow 90 days, or until a fix is released if sooner, before disclosing publicly.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| earlier | no |

Before 1.0.0, only the latest minor release receives fixes.

## Scope

In scope: anything that lets a caller break one of the invariants in [`CLAUDE.md`](CLAUDE.md) and the whitepaper, for example:

- obtaining a task or tool token without a verified mandate and a matching registry record;
- a tool receiving the task token, or an exchanged token wider than one tool and one action;
- a decision, approval, exchange, revocation or task close that takes effect without its evidence event, or evidence that can be altered without `mandatary verify` detecting it;
- a subagent mandate wider than its parent's, or a revoked mandate whose descendants keep working;
- an action marked approved without a signed approval from an authenticated approver;
- an agent avoiding or delaying a kill.

Out of scope:

- Development components that are deliberately insecure and documented as such: the `mock-idp` service, the dev key adapter's generated keys, the demonstration tools in `examples/demo_tools`, and the default credentials in `docker-compose.yml`.
- The example policy pack's business rules (`policies/bank-ap-reconciler`): it illustrates the mechanism and is not a recommended policy.
- Vulnerabilities in dependencies with no Mandatary-specific impact; report those upstream.
- Denial of service by volume against a single development instance.
