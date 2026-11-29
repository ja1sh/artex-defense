# ARTEX Defense | Purple Team Detection Validation v1

**Purpose:** Test that the SOC can see, correlate and triage ARTEX-relevant events. This exercise does not run ARTEX or test prevention. Allow about 60–90 minutes for the full set after setup; skip sources that are out of scope rather than treating them as passes.

## 1. Load the test plan

[Download the Runbooks V2 YAML](ARTEX-Defense-PlexTrac-V2.yaml).

**Runbooks V2:** In a non-production PlexTrac workspace, open **Runbooks → Test Plans** and use the test-plan import option if your tenant exposes it. Upload `ARTEX-Defense-PlexTrac-V2.yaml` using the native V2 test-plan import, not Reports → Findings and not a MITRE/SCYTHE parser. Verify the imported repository visibility and that all seven procedures appear in the order below, with two steps and success criteria each. Set internal tags in the UI after import. If the plan already exists, check for duplicates before importing again.

**Manual fallback:** In **Content Library → RunbooksDB**, create or select a private repository. Create the seven procedures below with their title, description, execution steps and success criteria. If you need taxonomy, use a custom methodology called **ARTEX Defense Validation**, the categories shown below as tactics, and one technique per procedure. Then use **Runbooks → Test Plans → New Test Plan**, add PTX-00 through PTX-06 in order, and save. The categories are exercise labels, not ATT&CK coverage claims.

The YAML passed the [PlexTrac Labs V2 preflight validator](https://github.com/PlexTrac-Labs/plextrac-testplan-validator/tree/1433f218ca4e06ffb98c01e59f1e56466de4be5b). The vendor's public schema is incomplete; import, enum handling and rendering were not tested in a tenant. Validate in your own sandbox; use manual creation if the import is unavailable or rejects the file. This is not a Findings CSV or a legacy Runbooks export.

## 2. Run it

Start an engagement from the test plan for the authorized client or internal business unit. Assign the exercise lead, replay operator, Blue operator and observer. Record the scope, repo/rule revision, UTC window, log paths and stop contact before replay.

- **Offline baseline:** [Pinned pack and fixtures](https://github.com/ja1sh/artex-defense/tree/5a4e51882430a4ade21156441cc4f6b600aad2ed). Install from the repository README, then run `artex-replay <fixture-path> --root .` on each input separately. Filter on `kind=correlation` for behavioral alerts. The [paired telemetry controls](https://github.com/ja1sh/artex-defense/tree/8c461b0758c10f0ea6de5980aa6be7b083c88eea/fixtures/telemetry-controls) are separately pinned.
- **SIEM check:** Use an approved test index or workspace scoped to the exercise. Pass selected fixture records through your mapped path and retain redacted evidence. Directly loading normalized records checks backend rule behavior, not raw-log collection or parser coverage. Mark those stages not evaluated unless separately exercised.
- **Minimum path:** PTX-00, PTX-01, PTX-02, PTX-05 and PTX-06 for web-capable teams. Add PTX-03 and PTX-04 only for in-scope cloud sources. Cloud-only teams can skip web checks and still run scope, relevant cloud, triage where applicable and closeout.

## 3. Procedures

### PTX-00: Confirm scope and telemetry

**Category:** Scope and closure. Set the engagement boundary and prove that required logs arrive before scoring alerts.

1. Exercise lead: record the approved test dataset or offline-only scope, operators, UTC test window, stop contact, pinned rule revision and cleanup owner. Disable forwarding, ticket creation and response actions. Stop if records appear outside the isolated path or contain secrets or real customer data.
   **Expected:** Scope and authorization are recorded. No production sources or response actions are in scope.
2. Blue: map source fields to EventId and UTC event time; verify trusted tenant/app/session joins for web, initiating actor for cloud, and stable resource IDs for vault. Run fixture files separately. Preserve relative event times when shifting to an approved test window, and record the time shift.
   **Expected:** One redacted record from each in-scope source confirms time and field mapping; missing sources are marked not evaluated.

### PTX-01: Check archived User-Agent fingerprint

**Category:** Web visibility. Verify the two existing atomic header fingerprints without inferring tool attribution.

1. Replay fixtures/archive_fingerprints.jsonl from the pinned pack. Record matched rule names, event IDs and attribution credit.
   **Expected:** Three atomic matches: one web_artex_enrich_user_agent and two web_artex_api_recon_user_agent, credited to Xint; zero correlation alerts.
2. Compare generic and absent header cases from the telemetry-controls fixtures. Note whether the mapped User-Agent field arrived.
   **Expected:** Neither header control triggers either fingerprint. A fingerprint match alone is not ARTEX attribution.

### PTX-02: Correlate web events without a fingerprint

**Category:** Web visibility. Distinguish lack of a recognizable header from a missing session key.

1. Replay marker-present, generic-header, header-absent and session-unmapped separately from the telemetry-controls fixtures. Preserve labels as log fields; do not send traffic.
   **Expected:** ad_probe_then_login appears once in each of the first three cases and not in session-unmapped. Web and auth atomic matches remain in all four.
2. Replay the positive baseline and check ad_login_then_sensitive_read. Verify TenantId, ApplicationId, trusted SessionId, successful access outcome and restricted classification in redacted evidence. If the session key is absent, do not substitute an IP or User-Agent.
   **Expected:** The baseline produces one ordered restricted-read correlation. A missing required join is a coverage gap, not a clean result.

### PTX-03: Verify cloud identity correlations

**Category:** Cloud visibility. Check whether detection follows the initiating identity rather than the target object.

1. Use the positive fixture's Graph and audit records only. Compare initiating ActorId and TenantId on both sides of each join, UTC event time and the role's privilege enrichment.
   **Expected:** One ad_discovery_then_credential and one ad_discovery_then_role; each ties to the correct initiating actor.
2. In isolated copies of the relevant ordered pairs, change only the final actor for one test and move only the final timestamp beyond ten minutes in another. Separate each replay and preserve the original positive result.
   **Expected:** No target correlation in either negative control; the individual records remain visible.

### PTX-04: Verify the distinct vault threshold

**Category:** Cloud visibility. Check resource distinctness within the same tenant, actor and vault.

1. Use only the vault records in the positive fixture. Compare the full set with a copy containing nine records and another where the tenth event repeats the ninth ResourceId but keeps its own EventId.
   **Expected:** ad_bulk_secrets fires once on ten distinct resources; no alert on nine or on ten records spanning only nine resources.
2. Capture tenant, actor, vault, count, event-time span and redacted resource identities. Use labels only; no vault access or secret retrieval is part of the exercise.
   **Expected:** Distinct-resource count and grouping are documented independently of event volume.

### PTX-05: Triage benign and approved activity

**Category:** Scope and closure. Evaluate both a clean baseline and the known correlation caused by legitimate activity.

1. Replay fixtures/benign.jsonl and fixtures/known_false_positive.jsonl separately. For the latter, have Blue check the exercise change record, identity and approved window.
   **Expected:** Benign fixture: zero correlations. Approved rotation: one ad_discovery_then_credential, recorded as expected benign activity, not as a detector miss or incident.
2. If the alert is noisy, assign a tuning owner and require a retest of both approved and unexpected activity before rollout.
   **Expected:** Disposition is evidenced; no blanket exclusion for all administrators or service accounts.

### PTX-06: Score, report and retest

**Category:** Scope and closure. Capture actionable gaps without conflating offline behavior, SIEM results or prevention.

1. Observer: record evaluation mode, procedure ID, expected and observed rule/event IDs, time range, evidence references and detection/triage outcome. Classify discrepancies as ingestion, mapping, rule logic, expected benign or not evaluated. Do not mark blocked or prevented; those controls were not exercised.
   **Expected:** Each case has an evidence-backed outcome. No-alert controls distinguish a valid non-match from missing input.
2. Assign each confirmed gap an owner, due date and repeatable retest. Clean up the isolated test dataset according to policy; have the lead verify evidence and submit the engagement only if approved.
   **Expected:** Report is ready for review with no credentials, personal data or raw customer logs attached.

## 4. Evidence and disposition

Use PlexTrac procedure notes, logs or redacted attachments for a record per case:

```text
Procedure / case:
Mode: offline replay | SIEM test dataset
Dataset / source / parser and rule revision:
UTC input and alert time; redacted event and alert references:
Expected versus observed rules:
Result: pass | fail | not evaluated
Gap or disposition: ingestion | mapping | rule logic | expected benign | none
Action owner / due date / retest criteria:
```

An expected no-alert is a pass only if the required input was proven visible and the control deliberately prevents a match. For the missing-session case, the *control* passes if the correlation cannot form, but a missing join in the organization's ordinary feed remains a **coverage gap**. Report verified gaps as findings where warranted, not every expected match or every skipped test. Keep offline and SIEM results separate.

See [PlexTrac: Runbooks](https://docs.plextrac.com/plextrac-documentation/product-documentation/runbooks), [creating a test plan](https://docs.plextrac.com/plextrac-documentation/product-documentation/runbooks/managing-test-plans/creating-a-test-plan), and [managing engagements](https://docs.plextrac.com/plextrac-documentation/product-documentation/runbooks/engagements).
