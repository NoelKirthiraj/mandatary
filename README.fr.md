# Mandatary

[English](README.md)

Une implémentation de référence ouverte de l'identité, de l'autorisation et des preuves pour les agents, destinée aux secteurs réglementés canadiens et à l'ensemble du secteur public.

Mandatary est une passerelle qui se place entre les environnements d'exécution des agents et les outils qu'ils appellent. Chaque agent est une entité de sécurité enregistrée, dotée d'une identité vérifiable. Chaque tâche s'exécute en vertu d'un mandat signé et limité dans le temps. Chaque appel d'outil est contrôlé par un point de décision de politique déterministe, situé à l'extérieur du modèle. Chaque décision, approbation et action est consignée dans un registre de preuves en ajout seulement, qu'un vérificateur peut rejouer. La conception est mise en correspondance avec la ligne directrice E-23 du BSIF, le Cadre de gestion des risques liés à la sécurité de l'IA du gouvernement du Canada et la Directive sur la prise de décisions automatisée, avec une table de concordance vers les instruments des États-Unis et de l'Union européenne.

La spécification est le document de travail [`docs/whitepaper.md`](docs/whitepaper.md). Lisez-le d'abord. Le fichier Markdown est la version 1.1, la spécification en vigueur; [`docs/whitepaper.pdf`](docs/whitepaper.pdf) est la version 1.0, telle que soumise à SSRN.

## État d'avancement

Ceci est la version 0.1.0. Les huit jalons sont terminés : le squelette fonctionnel, les politiques et les limites, l'approbation humaine, l'échange et la délégation, la fédération d'identités, les preuves et les exportations, les scénarios de menace et la conformité, ainsi que le scénario du secteur public. Rien ici n'est prêt pour la production. La pile de développement génère ses propres clés et fait confiance à un fournisseur d'identité fictif. Consultez [`PLAN.md`](PLAN.md) pour les jalons, leurs critères d'acceptation et leur état actuel.

| Jalon | Ce qu'il livre | État |
| --- | --- | --- |
| 1 Squelette fonctionnel | Registre, mandat signé, jeton de tâche, décision de politique, registre de preuves, un outil, `scripts/demo.sh`, `mandatary verify` | terminé |
| 2 Politiques et limites | Schéma Cedar et ensembles de politiques, limites cumulatives, règles d'arguments, niveaux d'incidence, escalade | terminé |
| 3 Approbation humaine | File d'approbation acheminée selon le niveau, console d'approbation, délais d'expiration avec solution de repli, coupe-circuit, événements d'approbation signés | terminé |
| 4 Échange et délégation | Jetons échangés propres à chaque outil et vérifiés par les outils, cache anti-rejeu DPoP, délégation atténuante aux sous-agents, révocation de tous les descendants, exemples OpenAI Agents SDK et Google ADK | terminé |
| 5 Fédération d'identités | Identité de charge de travail SPIFFE, Entra et Okta, attestation du condensé de configuration, suspension en cas de changement de configuration, arrêt déclenché par le mandant | terminé |
| 6 Preuves et exportations | Clôture et scellement des tâches, ensembles de vérification hors ligne, inventaire E-23, AI-BOM CycloneDX, transfert vers un SIEM, OpenTelemetry, historique des clés de signature | terminé |
| 7 Scénarios de menace et conformité | Scénarios OWASP ASI01 à ASI10 et d'usurpation d'identité, une vérification de conformité par ligne de conformité et son rapport, score d'exhaustivité des preuves, enregistrement des appels de modèle, indicateurs de risque | terminé |
| 8 Scénario du secteur public et publication | Scénario de la Directive sur la prise de décisions automatisée, publication v0.1.0 | terminé |

## Démarrage rapide

Il vous faut Docker avec Compose, `curl` et `jq`. [`uv`](https://docs.astral.sh/uv/) n'est nécessaire que pour exécuter les tests et l'exemple Python.

```sh
docker compose up -d --wait     # Postgres 16, the gateway on :8080, two demo tools, mock-idp on :8090
scripts/demo.sh                 # enrol, mandate, token, call, verify
```

La démonstration inscrit un agent et un approbateur. Un mandant signe un mandat qui permet les deux outils de démonstration jusqu'à 15 000 $ CA, et l'agent obtient un jeton de tâche. Sous l'ensemble de politiques `bank-ap-reconciler`, les appels de l'agent sont :
- refusés par une règle de l'ensemble (un paiement avant la consultation de la facture);
- autorisés (la consultation, puis un paiement de 1 250 $ CA);
- suspendus jusqu'à la signature de l'approbateur (un paiement de 12 000 $ CA), puis exécutés;
- refusés par la limite de dépenses (un paiement de 14 000 $ CA).

L'agent délègue ensuite la consultation à un sous-agent, avec un mandat atténué que la passerelle signe. L'approbateur met fin à la tâche parente, et l'appel suivant de l'agent comme du sous-agent échoue. Les deux chaînes sont vérifiées à la fin, signatures comprises :

```
== 18. Verify both evidence chains independently of the gateway, signatures included
    0 mandate_issued
    1 token_issued
    2 tool_call        payments.initiate
    3 decision         payments.initiate deny AP-DENY-PAYMENT-BEFORE-LOOKUP
    ...
   13 decision         payments.initiate escalate AP-ESCALATE-PAYMENT-OVER-10K
   14 escalation       payments.initiate escalate AP-ESCALATE-PAYMENT-OVER-10K
   15 approval         payments.initiate approved by approver@example.ca
   16 token_exchanged  payments.initiate
   17 tool_result      payments.initiate ok
   18 tool_call        payments.initiate
   19 decision         payments.initiate deny CORE-DENY-SPEND-LIMIT
   20 mandate_issued   mandate ecf4e008-8781-4738-ba11-85957369b625 depth 1
   21 revocation       killed by approver@example.ca
   22 decision         deny task-not-active
OK chain verifies: 23 events in correlation 77b1b58f-...; 2 signatures verified against trusted keys
    0 mandate_issued   mandate ecf4e008-8781-4738-ba11-85957369b625 depth 1
    ...
    6 revocation       killed by system:revocation-cascade
    7 decision         deny task-not-active
OK chain verifies: 8 events in correlation d20f419b-...; 1 signature verified against trusted keys
```

La console d'approbation se trouve à <http://localhost:8080/console/>. Connectez-vous avec l'identifiant d'un approbateur et sa JWK privée : la démonstration en laisse une dans le volume `/demo` du conteneur `cli`, ou enregistrez la vôtre avec `POST /v1/approvers`.

Vous mettez à niveau une pile démarrée avant le jalon 2? Les outils enregistrés à ce moment-là n'ont pas leurs attributs de politique. Exécutez `docker compose down -v` une fois pour repartir à neuf. Les migrations s'appliquent automatiquement au démarrage de la passerelle.

Pour de vrais agents, consultez les trois exemples d'environnement d'exécution. Les seuls outils de chacun sont des appels passant par la passerelle, et les trois exécutent le même scénario : une consultation autorisée et un paiement refusé, une délégation à un sous-agent, puis un arrêt.
- [`examples/claude-agent-sdk`](examples/claude-agent-sdk)
- [`examples/openai-agents`](examples/openai-agents)
- [`examples/google-adk`](examples/google-adk)

Chacun s'exécute avec un modèle réel lorsque la clé du fournisseur est définie, et en mode scénarisé sans elle. En mode scénarisé, leurs résultats sont identiques, ce que l'intégration continue vérifie.

## La séquence curl

Voici ce que fait `scripts/demo.sh`. Les clés, les signatures de mandat et les preuves DPoP sont produites avec la CLI `mandatary`. La démonstration l'exécute dans le conteneur `cli` de Compose (`docker compose run --rm -T cli ...`); si uv est installé, `uv run mandatary ...` fonctionne de la même façon. `$ADMIN` est le jeton d'administration. Avec l'adaptateur de développement, il est généré au premier démarrage : `docker compose exec -T gateway cat /var/lib/mandatary/admin-token`.

**1. Enregistrer les outils.** Un outil absent du registre ne peut être ni permis ni ciblé par l'acheminement. Le registre contient aussi ce que le point de décision de politique doit savoir sur l'outil : son niveau d'incidence (1 à 4), si un appel modifie l'état, et quel argument, le cas échéant, est un montant dépensé en dollars canadiens.

```sh
curl -X POST localhost:8080/v1/tools -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"tool_id":"payments.initiate","audience":"https://tools.mandatary.dev/payments","action":"initiate",
       "endpoint":"http://tools:8081/invoke/payments.initiate",
       "impact_tier":2,"state_changing":true,"spend_arg":"amount_cad"}'
```

**2. Faire confiance à la clé de signature d'un mandant, avec son droit d'octroi.** Le droit d'octroi est le maximum que peut accorder tout mandat qu'il signe : les outils et, au besoin, des plafonds pour `max_calls`, `max_spend_cad` et `max_state_changes`. Un mandat qui le dépasse est refusé à l'émission ([ADR 0011](docs/adr/0011-principal-entitlements-and-oversight-measures.md)); `PUT /v1/principals/{sub}/entitlement` le modifie.

```sh
mandatary dev keygen --out principal.jwk      # prints the public JWK
curl -X POST localhost:8080/v1/principals -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"sub":"controller@example.ca","idp":"https://idp.example.ca","jwk":<public JWK>,
       "entitlement":{"tools":["invoices.lookup","payments.initiate"],"limits":{"max_spend_cad":25000}}}'
```

**3. Inscrire l'agent et l'approuver.** La passerelle calcule le condensé de configuration à partir de `config` et inscrit l'agent à l'état `draft`, avec une entrée de lignée. Il ne peut obtenir de jeton tant qu'un approbateur nommé n'a pas approuvé sa configuration ([ADR 0013](docs/adr/0013-review-fixes-before-v0-1-0.md)). Chaque changement au registre est un événement de preuve `registry_change`, chaîné par agent, de sorte que la chaîne constitue la lignée de l'agent.

```sh
curl -X POST localhost:8080/v1/agents -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d @agent_record.json          # an agent_record without config_digest; see schemas/agent_record.schema.json
curl -X POST "localhost:8080/v1/agents/$AGENT_ID/approve" -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"approved_by":"model-risk@example.ca"}'
```

**4. Fournir le justificatif de la charge de travail et attester la configuration.** Avec l'adaptateur de développement, l'opérateur obtient un SVID qui lie l'identité de charge de travail de l'agent à sa clé, comme le ferait un enregistrement SPIRE. Dans un déploiement, le justificatif provient plutôt de SPIFFE, d'Entra ou d'Okta; consultez [Identité](#identité). Un attestateur enregistré, habituellement le pipeline de déploiement, signe ensuite le condensé de la configuration qu'il a déployée. L'agent ne se porte pas garant de sa propre configuration.

```sh
mandatary dev keygen --out agent.jwk
curl -X POST localhost:8080/v1/dev/svid -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"workload_id":"spiffe://dev.mandatary/agent/ap-reconciler","jwk":<agent public JWK>}'
mandatary dev keygen --out attester.jwk
curl -X POST localhost:8080/v1/attesters -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"deploy-pipeline","jwk":<attester public JWK>}'
mandatary dev attest --key attester.jwk --agent-id spiffe://dev.mandatary/agent/ap-reconciler --config-digest sha256:...
```

**5. Le mandant signe un mandat** (`schemas/task_mandate.schema.json`; la signature est une JWS ES256 détachée portant sur le JSON canonique des autres membres). Ses `limits` et ses `argument_rules` bornent ce que la tâche peut faire; consultez [Politiques](#politiques).

```sh
mandatary mandate sign mandate.json --key principal.jwk > signed-mandate.json
```

**6. L'agent demande un jeton de tâche**, en présentant le mandat, son justificatif de charge de travail, son condensé de configuration accompagné de la déclaration de l'attestateur à son sujet, ainsi qu'une preuve DPoP produite avec la clé à laquelle le justificatif est lié.

```sh
curl -X POST localhost:8080/v1/tasks -H 'Content-Type: application/json' \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/tasks)" \
  -d '{"mandate":<signed mandate>,"config_digest":"sha256:...","workload_credential":"<SVID>",
       "config_attestation":"<attester statement>"}'
# -> {"task_token":"...","token_type":"DPoP","expires_in":900,"corr_id":"..."}
```

**7. L'agent invoque un outil par l'intermédiaire de la passerelle.** En cas d'autorisation, la passerelle émet un jeton d'outil pour l'audience de cet outil et cette action, valide 30 secondes et lié par DPoP à une clé que la passerelle détient pour appeler les outils, et appelle l'outil avec celui-ci. Le jeton de tâche ne quitte jamais la passerelle.

```sh
curl -X POST localhost:8080/v1/invoke -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/invoke --token $TOKEN)" \
  -d '{"tool":"invoices.lookup","args":{"invoice_id":"INV-1001"}}'
# 200 {"decision":{"result":"allow","rules_fired":["CORE-ALLOW-MANDATED-TOOL"],"policy_version":"bank-ap-reconciler@..."},"result":{...}}
# 403 {"decision":{"result":"deny","rules_fired":["CORE-DENY-SPEND-LIMIT"],...}}
# 202 {"status":"pending","approval_id":"...","expires_at":"...","decision":{"result":"escalate",...}}
```

**8. Approuver un appel suspendu.** L'agent interroge `GET /v1/invoke/{approval_id}` (jeton de tâche et preuve DPoP pour cette URL) jusqu'à ce qu'un approbateur tranche. Un approbateur travaille dans la console ou avec la CLI :

```sh
curl -X POST localhost:8080/v1/approvers -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"sub":"approver@example.ca","display_name":"AP Approver","max_tier":3,"jwk":<approver public JWK>}'
mandatary approver decide <approval_id> approved --key approver.jwk --sub approver@example.ca --gateway http://localhost:8080
mandatary approver kill <corr_id> --reason "suspected compromise" --key approver.jwk --sub approver@example.ca
```

**9. Déléguer à un sous-agent.** L'agent demande, avec son propre jeton de tâche, un mandat atténué pour un sous-agent. La passerelle refuse tout ce qui est plus large que le mandat parent, réserve les limites de l'enfant à même le budget restant du parent et signe elle-même le mandat enfant. Le sous-agent le présente à `POST /v1/tasks` comme n'importe quel mandat. Consultez [Délégation](#délégation).

```sh
curl -X POST localhost:8080/v1/delegations -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/delegations --token $TOKEN)" \
  -d '{"mandate":{"agent_id":"spiffe://dev.mandatary/agent/lookup-helper","outcome":"Look up INV-1004",
       "permitted_tools":["invoices.lookup"],"limits":{"max_calls":2,"max_spend_cad":0},"expires":"..."}}'
# -> {"mandate":{...,"parent_mandate_id":"...","signature":{"kid":"<gateway key>",...}},"reserved":{...}}
```

**10. Clore la tâche.** Une fois le travail terminé, l'agent clôt sa propre tâche. La passerelle consigne `task_closed` et scelle la chaîne; consultez [Preuves](#preuves).

```sh
curl -X POST localhost:8080/v1/tasks/$CORR_ID/close -H 'Content-Type: application/json' \
  -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(mandatary dev dpop --key agent.jwk --url http://localhost:8080/v1/tasks/$CORR_ID/close --token $TOKEN)" \
  -d '{"summary":"Invoice INV-1001 reconciled"}'
# -> {"corr_id":"...","state":"closed","seal":"<gateway-signed JWS>"}
```

**11. Vérifier les preuves.** `mandatary verify` récupère les événements de la tâche et vérifie lui-même chaque schéma, numéro de séquence, lien et hachage. Il vérifie aussi chaque signature d'approbation et de révocation au moyen de clés de confiance : la clé enregistrée de l'approbateur (`GET /v1/approvers`), ou la clé publiée de la passerelle pour les délais expirés et les arrêts par l'administrateur. Chaque signature doit lier la tâche, l'approbateur, la décision et le condensé des arguments de son événement. Cela permet de détecter une approbation falsifiée ou réétiquetée, même si la chaîne entière a été réécrite. `--file` vérifie hors ligne un fichier JSON exporté, `--keys` désignant un fichier de clés de confiance (`{"approvers": [...], "principals": [...], "jwks": {...}}`). Le mandat signé fait partie des preuves; la vérification contrôle donc aussi sa signature : la clé enregistrée du mandant pour un mandat racine, une clé de la passerelle pour un mandat enfant. La vérification échoue si des événements signés sont présents et qu'aucune clé n'est fournie, sauf si vous passez `--skip-signatures`.

```sh
mandatary verify <corr_id> --gateway http://localhost:8080 --admin-token $ADMIN -v
```

## Politiques

Chaque invocation est tranchée par Cedar, à l'extérieur du modèle, comme une fonction pure du mandat, de la fiche de l'agent, de l'invocation, des compteurs de limites de la tâche, des signaux de risque et de la version de politique (invariant 2). La passerelle exécute un ensemble de politiques, défini par `MANDATARY_POLICY_PACK` (par défaut `bank-ap-reconciler`). Un ensemble est un répertoire de fichiers `.cedar` sous [`policies/`](policies). Il inclut toujours la politique de base ([`core.cedar`](src/mandatary/policy/core.cedar)), et chaque règle est validée par rapport au [schéma Cedar](src/mandatary/policy/schema.cedarschema) au démarrage de la passerelle; un ensemble qui échoue à la validation empêche la passerelle de démarrer.

Les décisions se prennent en deux étapes. D'abord, l'action Cedar `invoke` : tout forbid refuse, sinon un permit autorise. Ensuite, uniquement pour un appel qui serait autorisé, l'action `require_approval` : tout permit transforme le résultat en `escalate`. Un refus l'emporte donc toujours sur une escalade. Chaque règle porte un `@id`, et chaque règle déclenchée est signalée dans `rules_fired`.

- **Limites.** Les `max_calls`, `max_spend_cad` et `max_state_changes` du mandat bornent ce que la tâche est autorisée à faire. Un appel qui ferait dépasser sa limite à un compteur est refusé (`CORE-DENY-CALL-LIMIT`, `CORE-DENY-SPEND-LIMIT`, `CORE-DENY-STATE-CHANGE-LIMIT`). Seuls les appels autorisés sont comptés. Ils sont imputés au moment de l'émission du jeton d'outil, avant que l'outil réponde, de sorte qu'un appel qui échoue au niveau de l'outil compte quand même ([ADR 0004](docs/adr/0004-charge-limits-at-exchange.md)). Les compteurs sont verrouillés pendant toute la durée de chaque décision, de sorte que des appels simultanés ne peuvent pas se partager un budget restant. Un montant de dépense doit être un entier non négatif ou une chaîne décimale comportant au plus deux décimales (`CORE-DENY-SPEND-AMOUNT-INVALID`).
- **Règles d'arguments.** `argument_rules` associe à un outil des contraintes par argument : `max`, `min`, `enum`, `const`, `pattern`. Une violation entraîne un refus avec `CORE-DENY-ARGUMENT-RULE` plus une entrée `ARG:<argument>:<operator>` par contrainte violée. Un argument contraint qui est absent donne `ARG:<argument>:required`. Un mandat dont les règles sont mal formées n'obtient aucun jeton (`argument-rule-invalid`).
- **Niveaux d'incidence.** Le niveau effectif est le plus élevé entre l'`impact_tier` du mandat et celui de l'outil. Le niveau 3 et plus entraîne une escalade (`CORE-ESCALATE-TIER-3`). Un signal de risque `anomaly` fait escalader le niveau 2 (`CORE-ESCALATE-ANOMALY`). Les signaux de risque sont des intrants qu'une règle peut lire; ils ne peuvent pas décider à eux seuls. Jusqu'à ce que le jalon 3 ajoute le service d'approbation, un appel escaladé renvoie 403 avec `"result": "escalate"` et l'outil n'est pas appelé.
- **Versions.** Une version de politique est `<pack>@<digest>`, calculée sur chaque fichier de l'ensemble : base, schéma et ensemble. La passerelle stocke le texte de chaque version avant sa première décision, de sorte que `GET /v1/policies/{version}` (administrateur) renvoie exactement ce qui a tranché tout appel consigné.
- **Tests des ensembles.** Le fichier `cases.json` d'un ensemble énumère des invocations ainsi que leur résultat et leurs règles attendus; `uv run pytest tests/unit/test_policy_packs.py` exécute les cas de chaque ensemble. L'ensemble d'exemple, [`bank-ap-reconciler`](policies/bank-ap-reconciler), ajoute trois règles : aucun paiement avant la consultation d'une facture (`AP-DENY-PAYMENT-BEFORE-LOOKUP`), une approbation pour les paiements de plus de 10 000 $ CA (`AP-ESCALATE-PAYMENT-OVER-10K`) et une approbation pour toute modification d'état par un agent coté `E23:high` (`AP-ESCALATE-HIGH-RISK-STATE-CHANGE`). Ses seuils sont donnés à titre indicatif.

## Approbation humaine

Un appel escaladé est suspendu, et non refusé ([ADR 0002](docs/adr/0002-human-sign-off-semantics.md)).

- **File et acheminement.** La passerelle ouvre une approbation acheminée au niveau de l'appel, au moins le niveau 3. Seuls les approbateurs enregistrés avec un `max_tier` égal ou supérieur au `min_approver_tier` de la politique d'approbation la voient ou peuvent la trancher. L'approbateur voit le mandat, l'appel proposé et l'intégralité de ses arguments, la justification de l'agent, l'évaluation de la politique, les preuves recueillies jusque-là et l'effet de l'appel sur chaque limite.
- **Décisions signées.** Un approbateur signe chaque décision avec sa clé : une JWS ES256 liant l'approbation, la tâche, l'outil et le condensé des arguments. La signature constitue le justificatif. Rien de ce que détient un agent ne peut en produire une, et un mandant ne peut pas approuver sa propre tâche. Sur approbation, la passerelle revérifie la politique par rapport aux compteurs actuels, puis exécute exactement l'appel approuvé, une seule fois. Un refus lors de la revérification l'emporte.
- **Délais d'expiration.** Chaque politique d'approbation fixe un délai d'expiration, une solution de repli et un niveau minimal d'approbateur pour les niveaux 3 et 4. La politique de base `approval/default` accorde 900 secondes au niveau 3 et 3 600 au niveau 4. La seule solution de repli est le refus. Une échéance ne tombe jamais après l'expiration de la tâche elle-même, et un appel approuvé sur une tâche expirée est refusé (`task-expired`). Un balayage en arrière-plan, ainsi que toute lecture de l'approbation, la résout une fois son échéance passée. Un ensemble peut ajouter des politiques dans `approval.json`; un mandat en désigne une dans `approval_policy_ref`.
- **Arrêt.** `POST /v1/tasks/{corr_id}/kill`, par l'administrateur ou au moyen d'un arrêt signé par un approbateur, révoque une tâche en cours sans la coopération de l'agent. L'appel suivant de l'agent échoue, et toute approbation en attente est résolue comme arrêtée.
- **Résultats des outils.** Chaque événement `tool_result` consigne l'état de l'outil et un condensé de sa réponse, jamais la réponse elle-même ([ADR 0003](docs/adr/0003-record-tool-outcomes-as-digests.md)).
- **Preuves.** Chaque issue est un événement `approval` dont la `sig` se vérifie au moyen de la clé enregistrée de l'approbateur ou, pour les délais expirés et les arrêts par l'administrateur, de la clé publiée de la passerelle. Un arrêt consigne aussi un événement `revocation` avant de prendre effet.

## Identité

Chaque agent possède exactement une identité, liée à sa charge de travail et à sa configuration approuvée (R1, [ADR 0006](docs/adr/0006-workload-identity-federation-and-config-attestation.md)).

- **Adaptateurs.** Le champ `workload_identity.type` de la fiche de l'agent détermine l'adaptateur qui vérifie le justificatif. Une passerelle active n'importe lequel d'entre eux avec `MANDATARY_IDENTITY_ADAPTERS` :
  - **`spiffe` :** un **X.509-SVID** est le justificatif recommandé : sa chaîne est vérifiée jusqu'au paquet du domaine de confiance, et l'agent prouve sa possession avec la clé propre au SVID. Un **JWT-SVID** est également accepté. Le paquet provient de `MANDATARY_SPIFFE_BUNDLE_URL` pour le domaine de confiance `MANDATARY_SPIFFE_TRUST_DOMAIN`.
  - **`entra-fic` :** un jeton d'accès d'application seule Entra ID, issu de la fédération d'identités de charge de travail, pour l'audience de la passerelle. L'identité est l'`oid` du principal de service. Configurez `MANDATARY_ENTRA_TENANT_ID`, `MANDATARY_ENTRA_AUDIENCE` et, facultativement, `MANDATARY_ENTRA_AUTHORITY`.
  - **`okta` :** un jeton d'accès Okta de type « client credentials ». L'identité est l'identifiant du client. Un jeton Okta lié par DPoP doit être prouvé avec sa clé. Configurez `MANDATARY_OKTA_ISSUER` et `MANDATARY_OKTA_AUDIENCE`.
  - **`dev` :** l'autorité de certification de développement locale.
- **Justificatifs au porteur.** Les JWT-SVID et les jetons de fournisseur sans liaison de clé sont liés à la première clé DPoP avec laquelle ils sont présentés, et refusés avec toute autre clé. Ils sont aussi refusés une fois plus vieux que `MANDATARY_WORKLOAD_TOKEN_MAX_AGE_SECONDS`, 600 par défaut. Cette protection est plus faible qu'un X.509-SVID; privilégiez les justificatifs liés à une clé lorsque c'est possible.
- **Attestation de configuration.** Un attestateur enregistré signe le condensé de la configuration qu'exécute l'agent. La passerelle refuse un jeton si la déclaration est absente, non enregistrée, invalide, expirée, destinée à un autre agent ou portant sur un condensé autre que celui enregistré et approuvé. Elle est exigée par défaut (`MANDATARY_CONFIG_ATTESTATION`).
- **Changements de configuration.** `POST /v1/agents/{id}/config` consigne la nouvelle configuration dans la lignée, suspend l'agent et révoque ses tâches en cours ainsi que leurs sous-agents. `POST /v1/agents/{id}/approve` l'approuve de nouveau.
- **Expiration des tâches.** Une tâche prend fin à l'expiration de son jeton, soit au premier de `MANDATARY_TASK_TOKEN_TTL_SECONDS` et de l'`expires` du mandat; une tâche enfant ne se termine pas après sa tâche parente. Le balayage en arrière-plan consigne `task_expired`, rend toute réservation inutilisée au parent et scelle la chaîne.
- **Arrêt par le mandant.** Un mandant peut mettre fin à une tâche s'exécutant en vertu de son mandat en signant l'arrêt avec sa clé de signature de mandats.
- **Émetteurs locaux.** La pile Compose exécute `mock-idp` sur le port 8090, un substitut de SPIRE, d'Entra et d'Okta. La passerelle lui fait confiance afin que les flux fédérés puissent être exercés de bout en bout. Il émet des justificatifs à quiconque en demande : développement seulement.

## Délégation

Un sous-agent tient son autorité uniquement de son parent, et jamais plus que ce que son parent possède (invariant 5, [ADR 0005](docs/adr/0005-delegation-and-exchange.md)).

- **Atténuation.** Un mandat enfant ne peut désigner que des outils que possède son parent. Il ne peut pas survivre au parent, abaisser le niveau d'incidence, changer la politique d'approbation ni assouplir une règle d'argument; les règles d'arguments omises sont héritées. Il doit porter chaque limite du parent, dans les limites de ce qui reste au parent. Chaque violation est refusée avec une règle nommée, consignée dans la chaîne du parent avec la `policy_version` `delegation-checks@m4`. La profondeur est plafonnée par `MANDATARY_MAX_DELEGATION_DEPTH`, 3 par défaut.
- **Réservation.** Les limites d'un enfant sont réservées à même le budget du parent lorsque le mandat enfant est émis, et les propres décisions du parent les comptent comme utilisées. Un arbre de délégation ne peut pas, collectivement, dépasser les dépenses de son mandat racine.
- **Émission.** La passerelle signe le mandat enfant avec sa propre clé. Le sous-agent le présente à `POST /v1/tasks` et doit tout de même correspondre à sa propre fiche du registre (invariant 1). Un mandat qui désigne un parent n'est accepté que si la passerelle l'a émis, qu'il n'a pas été révoqué et que la tâche parente est toujours active. Le jeton de tâche de l'enfant porte `depth` et `parent_mandate_id`.
- **Révocation.** Mettre fin à une tâche révoque chaque mandat enfant qu'elle a émis et met fin à chaque descendant en cours. La chaîne de chaque descendant consigne une révocation signée par la passerelle (`system:revocation-cascade`) qui nomme l'ancêtre qui l'a causée.
- **Preuves.** La chaîne du parent consigne chaque mandat enfant (`mandate_issued` avec l'identifiant de mandat et la profondeur de l'enfant). La chaîne de l'enfant commence par le même identifiant de mandat.

## Jetons

- **Les jetons de tâche** sont liés par DPoP (RFC 9449) à la clé de l'agent. Chaque preuve est vérifiée quant à la méthode, l'URL, la fraîcheur et le hachage du jeton, et une preuve présentée deux fois est refusée (`dpop-proof-replayed`).
- **Les jetons d'outil** proviennent d'un échange interne à la passerelle selon la sémantique de RFC 8693. Le jeton de tâche est le sujet et la passerelle, la partie agissante. Le jeton désigne une seule audience d'outil et une seule action, est lié au condensé des arguments et à la clé DPoP d'envoi aux outils de la passerelle (`cnf.jkt`), et vit 30 secondes. Il n'y a aucun point de terminaison d'échange public, puisque chaque appel d'outil passe par le point de décision de politique.
- **Vérifications côté outil.** Un outil vérifie chaque jeton avec `mandatary.toolkit.ToolTokenVerifier`. Celui-ci vérifie la signature par rapport au JWKS de la passerelle, en le récupérant de nouveau une fois lorsqu'une nouvelle clé apparaît. Il vérifie aussi l'audience, la portée, la durée de vie de 60 secondes et les arguments, refuse un jeton rejoué et exige une preuve DPoP pour sa propre méthode et son URL, provenant de la clé à laquelle le jeton est lié. Passez `dpop`, `method` et `url` à `verify`; derrière un mandataire qui réécrit l'hôte, passez le point de terminaison enregistré.

## Preuves

- **Sceaux.** Lorsqu'une tâche est close, arrêtée ou expire, la passerelle signe un sceau portant sur sa chaîne : le nombre d'événements qu'elle contient et le hachage du dernier ([ADR 0007](docs/adr/0007-seals-exports-forwarding-and-key-history.md)). La chaîne de hachage montre qu'un événement a été modifié. Le sceau montre que des événements ont été supprimés à la fin, ou que la chaîne a été réécrite en entier. Les appels refusés après le sceau sont tout de même consignés après celui-ci.
- **Vérification.** `mandatary verify <corr_id>` récupère l'exportation de la tâche auprès de la passerelle. `mandatary verify --bundle export.json` vérifie une exportation hors ligne. Les deux vérifient chaque schéma, lien et hachage, chaque signature d'approbation, d'arrêt et de délai expiré, ainsi que le sceau. `--keys` substitue vos propres clés de confiance à celles de l'ensemble exporté.
- **Exportations.** `GET /v1/evidence/{corr_id}/export` renvoie les événements, le sceau et les clés de confiance d'une tâche. `GET /v1/exports/e23-inventory` est l'inventaire des modèles E-23 du BSIF, indiquant pour chaque agent son responsable, sa cote de risque, son approbation, sa validation, sa configuration, sa lignée et ses mesures opérationnelles ([schéma](schemas/exports/e23_inventory.schema.json)). `GET /v1/exports/aibom/{agent_id}` est une nomenclature d'IA (AI-BOM) CycloneDX 1.7 pour un agent.
- **SIEM.** Définissez `MANDATARY_SIEM_URL` (et `MANDATARY_SIEM_TOKEN`) pour transférer chaque événement de preuve en JSON délimité par des sauts de ligne, au moins une fois et dans l'ordre d'écriture. Une panne du SIEM retarde le transfert, mais ne fait rien perdre et ne bloque jamais une requête.
- **Traçage.** Lorsque la variable standard `OTEL_EXPORTER_OTLP_ENDPOINT` est définie, la passerelle exporte des segments OpenTelemetry. L'identifiant de trace d'une tâche est son identifiant de corrélation, de sorte qu'une trace et sa chaîne de preuves se retrouvent au moyen du même identifiant. Les segments ne portent jamais de valeurs d'arguments ni de jetons.
- **Rotation des clés.** `/.well-known/jwks.json` ne publie que la clé de signature active. `/.well-known/mandatary-evidence-keys.json` publie chaque clé que la passerelle a utilisée, avec ses dates, afin que les preuves signées avant une rotation se vérifient toujours. `mandatary dev rotate-key` effectue la rotation de la clé de développement.

## Évaluation

L'implémentation produit ses propres preuves de conformité (section 9 du livre blanc; [`evals/`](evals), [ADR 0008](docs/adr/0008-model-calls-risk-indicators-and-evaluation.md)). Tout s'exécute contre une passerelle en fonctionnement, dans l'intégration continue à chaque poussée, et les rapports sont joints à chaque publication.

- **Scénarios de menace.** Un par menace agentique OWASP, ASI01 à ASI10, plus l'usurpation d'identité d'agent. Chacun tente l'attaque et vérifie qu'elle a été bloquée ou retenue pour un humain, que la règle attendue a été consignée et que les preuves se vérifient.
- **Conformité.** Au moins une vérification exécutable par ligne du tableau de conformité du livre blanc. `python -m evals.conformance.report` produit le rapport de conformité, qui met chaque ligne en correspondance avec E-23, le Cadre de gestion des risques liés à la sécurité de l'IA du GC, la Directive sur la prise de décisions automatisée, les principes du NIST et l'OWASP, avec les identificateurs de contrôle de l'ITSP.10.033 que l'annexe B du cadre donne pour chaque ligne ([`docs/compliance-map.md`](docs/compliance-map.md), [ADR 0010](docs/adr/0010-itsp-10-033-identifiers-from-the-framework-appendix.md)).
- **Exhaustivité des preuves.** Une tâche Inspect exécute chaque exemple d'environnement d'exécution et évalue si les preuves à elles seules permettent de reconstituer ce qu'a fait l'environnement d'exécution : appels d'outils, décisions, escalades, condensés des entrées et sorties du modèle, intégrité et sceaux.
- **Appels de modèle.** Un environnement d'exécution signale chaque invocation de modèle par condensé (`POST /v1/model-calls`). Un appel signalé à un modèle autre que celui approuvé pour l'agent est refusé. La passerelle ne sert pas d'intermédiaire aux appels de modèle : un appel que l'environnement d'exécution ne signale pas n'est pas vérifié ([ADR 0008](docs/adr/0008-model-calls-risk-indicators-and-evaluation.md)).
- **Indicateurs de risque.** Une rafale de refus, ou un taux d'appels supérieur à la référence propre à l'agent, active le signal `anomaly` et fait escalader les appels de niveau 2 vers un humain. Les seuils sont les paramètres `MANDATARY_RISK_*`. Un disjoncteur refuse les appels à un outil tant qu'au moins la moitié de ses appels des cinq dernières minutes ont échoué (`CORE-DENY-CIRCUIT-OPEN`; paramètres `MANDATARY_BREAKER_*`).
- **Exemple du secteur public.** [`examples/public-sector-intake`](examples/public-sector-intake) est un assistant de réception des demandes de prestations, au niveau d'incidence II de la Directive sur la prise de décisions automatisée, devant sa propre passerelle (`docker compose --profile intake up`). Les approbations passent sur la seule foi de la politique, comme le niveau II le permet; chaque refus exige une explication et la décision signée d'un agent de programme ([ADR 0009](docs/adr/0009-directive-level-ii-and-the-public-sector-intake-example.md)). Son README énumère chaque exigence de l'annexe C et indique si la passerelle ou le ministère y satisfait.

## Refus

Lorsque la passerelle refuse une requête avant l'exécution du point de décision de politique, elle consigne un événement `decision` avec la `policy_version` `issuer-checks@m1` et la vérification échouée dans `rules_fired` ([ADR 0001](docs/adr/0001-record-gateway-refusals-as-decision-events.md)). Les vérifications d'émission de jetons s'exécutent dans cet ordre : `mandate-schema-invalid`, `mandate-signer-unknown`, `mandate-signer-not-principal`, `delegation-not-issued-by-gateway`, `mandate-revoked`, `mandate-signature-invalid`, `argument-rule-invalid`, `approval-policy-unknown`, `mandate-not-yet-valid`, `mandate-expired`, `mandate-replayed`, `agent-not-registered`, `identity-adapter-not-enabled`, `workload-credential-invalid`, `dpop-proof-invalid`, `workload-key-mismatch`, `workload-credential-rebound`, `dpop-proof-replayed`, `agent-not-approved`, `workload-identity-mismatch`, `config-attestation-missing`, `config-attester-unknown`, `config-attestation-invalid`, `config-attestation-mismatch`, `config-attestation-expired`, `config-digest-mismatch`, `tool-not-in-manifest`, `tool-not-registered`, `principal-entitlement-exceeded`, `principal-limit-exceeded`. Vérifications d'invocation : `task-not-active`, `dpop-proof-invalid`, `token-sender-mismatch`, `dpop-proof-replayed`, `task-token-invalid`, `agent-config-changed`; l'interrogation de l'approbation d'une autre tâche consigne `approval-unknown` dans la tâche de l'appelant. Un arrêt refusé demandé par un mandant est consigné dans la tâche visée sous `principal-not-accountable`. Un appel à un modèle hors de la configuration de l'agent est consigné avec la `policy_version` `model-checks@m7` : `model-not-in-configuration`. Les tentatives d'approbation refusées sont consignées avec la `policy_version` `approval-checks@m3` : `approval-payload-mismatch`, `approval-stale`, `approver-tier-insufficient`, `approver-is-principal`, et `task-expired` pour un appel approuvé dont la tâche a pris fin.

## Développement

```sh
uv sync --all-extras
uv run pytest                                              # unit tests, no network
scripts/typecheck.sh                                       # mypy strict, each example separately
uv run ruff check . && uv run ruff format --check .
MANDATARY_URL=http://localhost:8080 uv run pytest -m integration   # against docker compose
MANDATARY_INTAKE_URL=http://localhost:8082 uv run pytest -m integration tests/integration/test_public_sector_intake.py   # docker compose --profile intake
uv run playwright install chromium && MANDATARY_URL=http://localhost:8080 uv run pytest -m e2e   # the console, in a browser
(cd console && npm ci && npm run typecheck && npm test)              # console signing tests
```

## Structure du dépôt

```
CLAUDE.md        objet, invariants, conventions pour quiconque (ou tout agent) travaille sur le code
PLAN.md          jalons et critères d'acceptation
docs/            le livre blanc, les figures et les ADR
schemas/         JSON Schema des cinq types de fiches (fiche d'agent, mandat de tâche, jeton de tâche, jeton d'outil, événement de preuve)
src/mandatary/   la passerelle : registre, émetteur, point de décision de politique, registre de preuves, adaptateurs d'identité, CLI
policies/        ensembles de politiques (les exemples bank-ap-reconciler et public-sector-intake) et leurs cas de test
alembic/         migrations de la base de données
console/         la console d'approbation (React, Vite), servie par la passerelle à /console
examples/        outils de démonstration, mock-idp, le scénario commun et les exemples d'environnement d'exécution Claude, OpenAI et Google, et l'exemple de réception du secteur public
scripts/demo.sh  la démonstration de bout en bout
tests/           tests unitaires (sans réseau) et tests d'intégration (contre docker compose)
evals/           scénarios de menace, vérifications et rapport de conformité, banc d'essai d'exhaustivité des preuves
```

Les identifiants de schéma sont publiés sous `https://mandatary.ca/schemas/`.

## Invariants

Les sept invariants de `CLAUDE.md` constituent le contrat, et les tests les vérifient. En bref : aucun jeton de tâche sans mandat vérifié et sans fiche correspondante dans le registre; une décision de politique est une fonction pure qui renvoie allow, deny ou escalate avec ses règles et sa version de politique, et les signaux dérivés du modèle sont des intrants, jamais la décision; chaque changement d'état consigne un événement de preuve chaîné par hachage avant de prendre effet; les outils reçoivent des jetons échangés propres à chaque outil, jamais le jeton de tâche; la délégation ne fait qu'atténuer et la révocation atteint chaque descendant; une approbation est un événement signé par un approbateur authentifié, à l'extérieur de tout environnement d'exécution; l'arrêt est une opération de la passerelle qui ne dépend pas de la coopération de l'agent.

## Licence

Licence Apache 2.0. Copyright 2026 Noel Kirthiraj. Consultez [`LICENSE`](LICENSE).

Le livre blanc contenu dans `docs/` fait l'objet d'une licence distincte, CC BY-NC-ND 4.0.

## Auteur

Noel Kirthiraj, Toronto. noel@kirthiraj.com
