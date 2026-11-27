# ADR 0009: Directive level II in the conformance report and the public-sector intake example

Status: accepted, milestone 8
Date: 2026-11-27

## Context

Milestone 8 adds a public-sector example at impact level II under the Treasury Board Directive on Automated Decision-Making. Reading the Directive (version modified 2025-06-24) for it showed two things.

- **Table 3 overstates level II.** Whitepaper Table 3, row 6 ("Impact-tiered human approval with full context"), gives the Directive's obligation as "Levels II to IV intervention", and the conformance report repeated it. Appendix C, "Ensuring human involvement" (section 6.3.13), says otherwise: at levels I and II the system may make decisions and assessments without direct human involvement, with humans involved in quality assurance and able to intervene where appropriate. A human final decision is required at levels III and IV.
- **Level II leaves the line to the department.** The Directive permits a level II system to deny a benefit with no human involved, provided the client gets a detailed plain-language explanation (Appendix C, "Explanation") and is told of recourse (6.4.1). An example has to choose.

## Decision

1. **Row 6 of the conformance report** gives the Directive's obligation as "Human final decision at levels III and IV; human intervention where appropriate at I and II". This departs from whitepaper Table 3, which should be corrected in its next version. The row's checks are unchanged: they test the gateway's sign-off mechanism, which is the same whichever level calls for it.
2. **The example escalates every denial.** The `public-sector-intake` pack lets the agent approve on policy alone, as level II permits, and sends every denial to a program officer (`PSI-ESCALATE-DENIAL`), whatever tier the denial tool is registered at. This exceeds level II, and the example's README says so. A denial is the decision a client is most likely to challenge and the one level II already singles out for a detailed explanation, so it is where a department is most likely to want a human; the example shows the mechanism, and a department can move the line by changing the pack.
3. **The explanation and recourse are mandate argument rules, not policy.** Cedar sees only the mandate's argument rules as evaluated, not the arguments themselves, so the requirement that a denial carry an explanation of 80 to 2,000 characters and the program's recourse link is written into the mandate the program manager signs. A mandate without those rules would let a denial through to the officer without them; the officer, who sees the full arguments, is the second check.
4. **A separate gateway in compose.** The gateway loads one policy pack. The example runs against a second gateway, with its own Postgres and tools, under the compose profile `intake`; the default stack is unchanged. CI starts the profile and runs the example against it.

## Consequences

- The conformance report and the whitepaper disagree on row 6 until the whitepaper is revised; `docs/compliance-map.md` explains the difference. (2026-11-27: whitepaper version 1.1 adopts the correction; version 1.0, published on SSRN, keeps the original wording.)
- The example's evidence shows level II exactly where it is permissive (approvals with no human) and a stricter departmental choice where it is not required (denials), so a reader can see both in one run.
- The Directive's notice, peer review, GBA Plus, training and approval-to-operate requirements are the department's. The example's README lists every Appendix C requirement and says which the gateway evidences and which it cannot.
