# Qualification (IQ / OQ / PQ)

For teams that must validate a computerised system before use (GxP, 21 CFR
Part 11, EU Annex 11) or that want a repeatable acceptance record.

`scripts/validation_kit.py` covers installation and operational qualification.
It needs only Python's standard library and a platform administrator's
credential, and it works from outside the deployment:

```
scripts/validation_kit.py https://acp.example.internal "$ADMIN_KEY" \
    --ca ca.pem --image-digest sha256:... --out acp-qualification-2026-01
```

It writes `<out>.json` (every test with requirement, expected and observed
result) and `<out>.md` (the same as a record with a deviation list and
signature lines, and the SHA-256 of the JSON so the two stay tied together).
Exit status is 0 only if every test passed.

## What it tests

| Stage | Tests | What they establish |
|---|---|---|
| IQ | IQ-01 to IQ-08 | The version installed; no insecure setting in effect; production profile; OPA, PostgreSQL and Vault in use; ledger keys published |
| OQ | OQ-01 to OQ-03 | Authentication; identity taken from the credential, not headers |
| OQ | OQ-04 to OQ-05 | Role-based authorisation |
| OQ | OQ-06 to OQ-08 | Segregation of duties for models and agents |
| OQ | OQ-09 to OQ-10, OQ-21 | Tenant isolation |
| OQ | OQ-11 to OQ-16 | Least privilege; human approval bound to the exact action, by a second person, used once |
| OQ | OQ-17 | Kill switch |
| OQ | OQ-18 to OQ-20, OQ-22 | Governed execution; completeness, integrity and protection of the audit trail |

The operational tests create two throwaway tenants (`oq-a-...`, `oq-b-...`)
and leave them in place: their audit entries are part of the evidence.

`--iq-advisory` reports installation findings without failing on them, for a
staging instance. Do not use it for the record of a production system.

## What it does not test

- Your identity provider, network, database backups and key custody. Those
  are in `docs/compliance/control-mapping.md` under operator responsibilities.
- Behaviour under load or failure. The repository's own fault-injection tests
  (`tests/security/test_fault_injection.py`) cover dependency failures in a
  test process, not in your cluster.
- Anything about your agents. That is PQ.

## PQ template

Performance qualification shows the system does your job in your environment.
For each agent that will run in production, record:

| Field | Content |
|---|---|
| Intended use | The task, the users, the decisions it informs |
| Agent and version | From `GET /api/v1/agents/{id}` (the version is sealed) |
| Model | The inventory record, its risk tier, the evaluation runs and who approved it |
| Tools | Each tool granted, its risk class, data classes and egress hosts |
| Policy | The tenant policy version and the packs enabled |
| Test cases | Representative tasks with expected outcome, including ones that must be refused or held for approval |
| Results | Task ids; the audit export for those tasks (`GET /api/v1/audit/export`) verified with `acp-audit-verify` |
| Acceptance | Who reviewed, deviations, decision |

Re-run IQ/OQ after an upgrade or a configuration change, and PQ when an
agent, its model, its tools or the policy changes. The audit ledger records
each of those changes (`AgentUpdated`, `ModelApproved`, `PolicyChanged`), which
gives you the trigger list.

## Status

The protocol was written by the authors of the software. It has been run in
CI against a throwaway cluster. It has not been reviewed by a quality unit or
used in a regulatory submission; treat it as a draft for your own procedure.
