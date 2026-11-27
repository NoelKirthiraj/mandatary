# ADR 0006: Workload identity federation, bearer credential binding and configuration attestation

Status: accepted, milestone 5
Date: 2026-11-27

## Context

Section 6.1 of the whitepaper says an agent authenticates with a SPIFFE X.509 or JWT SVID, or a federated identity credential from the enterprise identity provider, and presents its current configuration digest; the gateway accepts the identity only if credential and digest match the registry. Requirement R1 says an agent whose configuration differs from the registered one cannot assert its identity. Until milestone 5 the only adapter was a development CA, and the configuration digest was reported by the agent itself, so a modified runtime could claim the approved digest.

## Decision

1. **One adapter per identity type.** The agent record's `workload_identity.type` selects the adapter that verifies the credential: `dev`, `spiffe`, `entra-fic` or `okta`. A gateway enables any set of them (`MANDATARY_IDENTITY_ADAPTERS`). A credential is never tried against another type's adapter.
2. **SPIFFE.** The adapter trusts one trust domain and fetches its bundle from a SPIFFE bundle endpoint, refreshing on key rotation.
   - **X.509-SVID:** the certificate chain is verified to the bundle's X.509 authorities, and the SPIFFE ID is the leaf's single URI SAN. The workload signs its DPoP proofs with the SVID's own key, so the task token is bound to an attested key. This is the strongest option and the recommended one.
   - **JWT-SVID:** validated with py-spiffe against the bundle's JWT authorities, with the gateway as audience.
3. **Entra ID and Okta.** The agent obtains an access token for the gateway from its provider: Entra workload identity federation, or an Okta client-credentials grant. The adapter discovers the provider's keys and checks issuer, audience, expiry and age (`MANDATARY_WORKLOAD_TOKEN_MAX_AGE_SECONDS`, default 600). It accepts only an application's token, never a person's:
   - **Entra:** `idtyp` is `app` with no `scp`, the `tid` is the configured tenant, and the identity is the service principal's `oid`.
   - **Okta:** `sub` equals `cid`, and the identity is the client ID.
4. **Bearer credentials are bound on first use.** JWT-SVIDs and provider tokens without a confirmation claim do not name a key. The gateway binds each one to the first DPoP key it is presented with. It refuses it with any other key (`workload-credential-rebound`) until the credential expires. A token that does carry `cnf.jkt`, such as an Okta DPoP-bound token, is bound to that key from the start. First-use binding is weaker than an X.509-SVID: a credential stolen before its first use can be bound to the thief's key. The short maximum age limits that window, and institutions that can should prefer X.509-SVIDs or sender-constrained provider tokens.
5. **The configuration digest is attested, not self-reported.** A registered attester signs a statement: this agent, this configuration digest, valid until then. Attesters are registered keys (`POST /v1/attesters`), like approvers; typically the deployment pipeline, build system or admission controller that knows what it deployed. The token request carries the statement, and the gateway refuses it when:
   - it is missing (`config-attestation-missing`);
   - it is from an unregistered attester (`config-attester-unknown`);
   - it does not verify (`config-attestation-invalid`);
   - it is for another agent (`config-attestation-mismatch`);
   - it has expired (`config-attestation-expired`);
   - its digest is not the agent's registered, approved configuration, or the agent reports a different one (`config-digest-mismatch`).

   Attestation is required by default (`MANDATARY_CONFIG_ATTESTATION=required`). `optional` accepts the agent's own report when no statement is presented, for development only.
6. **A changed configuration suspends the agent.** `POST /v1/agents/{id}/config` registers the new configuration with a lineage entry and sets the agent to `suspended`. It also revokes every running task of the agent, and their descendants, by gateway-signed kills: those tokens were issued for the old digest. `POST /v1/agents/{id}/approve` approves the new configuration and records who approved it. Until then no token is issued, and afterwards the old configuration's attestation is a mismatch.
7. **A principal can kill their own task.** The kill is signed with the principal's registered mandate-signing key. The gateway accepts it only for tasks under that principal's mandates (`principal-not-accountable` otherwise). `mandatary verify` checks such signatures against the principal trust store (`GET /v1/principals`).

## Consequences

R1 now holds against a modified runtime: it cannot obtain a token for a configuration no attester vouched for, and it cannot present another workload's credential with its own key. The adapters are tested against local issuers: in-process mocks in the unit tests, and the development-only `mock-idp` Compose service over the network in the integration tests. They have not been run against real SPIRE, Entra or Okta deployments in this repository. Verifying a principal's authentication assurance (`auth_level`) against their identity provider is not part of this milestone.
