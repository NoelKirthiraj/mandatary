# Public-sector intake at Directive level II

A benefit intake assistant at impact level II under the Treasury Board [Directive on Automated Decision-Making](https://www.tbs-sct.canada.ca/pol/doc-eng.aspx?id=32592) (version modified 2025-06-24). The program, its eligibility rule and its applications are fictitious. The agent is scripted, with no model: the example is about what the gateway does with each call, which would be the same whatever proposed it.

## Run it

```sh
docker compose --profile intake up -d --build --wait   # a second gateway, on port 8082, with the public-sector-intake pack
uv run python examples/public-sector-intake/agent.py
```

It prints `SCENARIO {json}` and exits non-zero unless every step below happened as described. CI runs it through `tests/integration/test_public_sector_intake.py`.

## What happens

Each application is one task, under a mandate the program manager signs for it. The mandate permits reading the application, assessing eligibility and one decision. Its argument rules require a denial to carry a plain-language explanation (80 to 2,000 characters) and the program's recourse link.

1. **APP-0001, eligible.** An approval attempted before the assessment is refused (`PSI-DENY-DECISION-BEFORE-ASSESSMENT`). After the assessment, the agent approves the application and the gateway issues it with no human involved, as level II permits.
2. **APP-0002, not eligible.** A denial without an explanation is refused (`CORE-DENY-ARGUMENT-RULE`). A denial with one is escalated (`PSI-ESCALATE-DENIAL`). A program officer reads the denial and its explanation and signs an approval; only then does the gateway exchange a token and the program system issue the denial.
3. **APP-0003, proposed denial overridden.** The agent proposes a denial; the officer rejects it, and the file goes to manual assessment. The rejection is a signed approval event, and no denial reaches the program system: a human override, which section 6.3.4 requires departments to document.

Every task's evidence chain verifies, approver signatures included.

## Escalating denials exceeds Level II

At level II, Appendix C ("Ensuring human involvement") lets the system make decisions and assessments without direct human involvement; humans are involved in quality assurance and can intervene where appropriate. A human final decision is required only from Level III. This example lets the agent approve on its own but sends every denial of a benefit to a program officer, which exceeds Level II. It does so because a denial is the decision a client is most likely to challenge, and the one for which level II already requires a detailed explanation; a department may set the line elsewhere by changing `policies/public-sector-intake/rules.cedar`. [ADR 0009](../../docs/adr/0009-directive-level-ii-and-the-public-sector-intake-example.md) records the choice.

## Appendix C at level II

Each requirement in Appendix C, what it asks at level II, and who meets it. "Gateway" means the gateway enforces it or leaves evidence of it; "Department" means it is the institution's to do, and the gateway cannot show it.

| Requirement | Level II asks | Who meets it, and the evidence |
| --- | --- | --- |
| Notice (6.2.1 to 6.2.2) | A plain-language notice through every service delivery channel in use | Department. The gateway does not reach clients. |
| Explanation (6.2.3) | The published level I explanation, plus a detailed plain-language explanation with any decision that denies a benefit or service, giving the principal factors and linking to the published explanation | Gateway, in part: a denial without an explanation of at least 80 characters and the program's recourse link is refused, and the evidence log holds a digest of the arguments sent. Department: writing the published explanation and the content of each one. |
| Peer review (6.3.7) | Consult at least one qualified expert and publish the review or a plain-language summary | Department. |
| Gender-based Analysis Plus (6.3.8) | A GBA Plus, consulted with the department's diversity and inclusion experts, covering impacts on population groups and measures to address risks | Department. |
| Training (6.3.9) | Role-based training on using and explaining the system, at a high level | Department. |
| Ensuring human involvement (6.3.13) | The system may decide without direct human involvement; humans in quality assurance, able to intervene where appropriate | Gateway: approvals go through on policy alone; every denial waits for a program officer's signed decision (exceeds level II); a rejected denial is recorded as a signed approval event and never reaches the program system. |
| Approval for the system to operate (6.3.14) | The assistant deputy minister responsible for the program | Department decides. Gateway records: the agent's registry record carries its lifecycle state, its owner and its risk rating (`DADM:level-2`), and the gateway issues no task token to an agent that is not approved. |

Other sections of the Directive the example touches:

| Section | What it asks | Gateway evidence |
| --- | --- | --- |
| 6.2.7 Documenting decisions | Document the decisions made or assisted by the system | Every decision, escalation, approval and tool result is a hash-chained evidence event, with digests of the arguments and results. The program system keeps the decision itself. |
| 6.3.4 Human overrides | Document human overrides of the system's decisions | The officer's rejection of APP-0003's denial is a signed `approval` event with result `rejected`. |
| 6.4.1 Recourse | Inform clients of recourse options | A denial must name the program's recourse link, checked by the mandate's argument rule. |

The Directive's other requirements (the Algorithmic Impact Assessment, data quality, testing and monitoring, legal consultation, reporting on the Open Government Portal) are the department's and are not shown here.

## Files

- `agent.py`: the scripted agent, the program manager's mandates and the program officer's decisions.
- `../demo_tools/intake.py`: the program system's four tools, which accept only exchanged tool tokens.
- `../../policies/public-sector-intake/`: the policy pack (`rules.cedar`) and its policy cases (`cases.json`).
