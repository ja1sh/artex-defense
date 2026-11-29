# Replay controls: missing fingerprint vs. missing join

Check whether the HTTP marker and the behavioral correlation stand on their
own. These four synthetic cases use the same two normalized records: a web
security event and a successful login one minute later. Run each file separately.
No requests, payloads, external services, or real identifiers are used.

| Fixture | Change | Fingerprint | Probe-then-login |
|---|---|---|---|
| `marker-present.jsonl` | Known header and trusted session join | Match | Match |
| `generic-header.jsonl` | Replace only the header | No match | Match |
| `header-absent.jsonl` | Omit only the header | No match | Match |
| `session-unmapped.jsonl` | Starting with the absent-header case, omit the web record's `SessionId` | No match | No match; join unavailable |

Both behavioral atomic rules match in all four runs. Only
`ad_probe_then_login` is a correlation; the fingerprint is an atomic match
and does not attribute activity to ARTEX. A lost session join is a coverage
gap, not evidence that suspicious activity stopped.

From the repository root after installing the package:

```sh
for file in fixtures/telemetry-controls/*.jsonl; do
  printf '\n%s\n' "$file"
  artex-replay "$file" --root .
done
```

To reproduce in a SIEM, send each case to an isolated test dataset through the
actual normalization pipeline. Compare rule and event IDs, verify the mapped
session key, and record missing fields separately from clean results. The
offline checks do not validate raw-log ingestion, a live SIEM, or a fork.
See the [deployment checklist](release-checklist.md) and [telemetry contract](telemetry.md).
