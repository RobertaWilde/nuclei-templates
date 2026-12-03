# Template Dependencies

Some checks only make sense after another template has confirmed the target.
For example, a Jellyfin detector should run before Jellyfin vulnerability
templates, and a DNS takeover detector should run before the HTTP takeover
confirmation.

Template dependencies let the scheduler express that order directly instead of
splitting the scan into manual rounds.

## Declaration format

Dependencies live under the existing `info.metadata` map, so templates that do
not use them remain valid Nuclei templates:

```yaml
id: CVE-2021-21402

info:
  name: Jellyfin <10.7.0 - Local File Inclusion
  metadata:
    dependencies:
      - id: jellyfin-detect
```

Use `id` or `template` for each dependency:

```yaml
info:
  metadata:
    execution-order: 20
    dependencies:
      - id: service-detect
      - template: dns/takeover-detect.yaml
```

- `id` resolves the template `id` field.
- `template` or `path` resolves a repository-relative template path.
- A plain string is accepted and is interpreted as an id or path based on its
  format.
- `execution-order` is an optional integer tie-breaker for templates that are
  otherwise ready at the same time. Dependencies always take precedence.

The scheduler builds a dependency-first order from the requested templates.
Cycles, duplicate ids, and unknown references fail closed: affected templates
are never executed.

## Execution semantics

A dependency is a prerequisite, not just an ordering edge:

1. The dependency is executed first.
2. The dependent template runs only when every dependency executed successfully
   and matched.
3. If a dependency did not match, the dependent template is skipped.
4. If a dependency is missing or cannot be executed, the dependent template is
   skipped.
5. A skipped dependent always has `verification: unverified` and
   `verified: false`.

| Status | `verification` | `skip_reason` | Meaning |
| --- | --- | --- | --- |
| `matched` | `verified` | none | Template ran and produced a finding |
| `not_matched` | `verified` | none | Template ran without a finding |
| `error` | `unverified` | none | Template could not be executed |
| `skipped` | `unverified` | `dependency_not_matched` | A prerequisite did not match |
| `skipped` | `unverified` | `dependency_missing` | A prerequisite does not exist |
| `skipped` | `unverified` | `dependency_error` | A prerequisite failed to execute |
| `skipped` | `unverified` | `dependency_cycle` | The dependency chain contains a cycle |
| `skipped` | `unverified` | `dependency_unverified` | A prerequisite was itself unverified |

This is equivalent to manually running the probe round first and only running
the validation round for targets that passed the probe.

## Scheduler

Plan the dependency-first order without running anything:

```bash
python3 tools/template_dependencies.py plan \
  --root . \
  --template CVE-2021-21402 \
  --template worksites-takeover
```

Run the templates through Nuclei and write a JSON report:

```bash
python3 tools/template_dependencies.py run \
  --root . \
  --template CVE-2021-21402 \
  --target https://example.test \
  --output dependency-results.json
```

Each Nuclei finding is treated as `matched`. A template that exits without a
finding is `not_matched`. Additional Nuclei flags can be passed with
`--nuclei-arg`.

The `plan` and `run` commands both emit stable JSON. The `run` report includes
the execution order, per-template results, missing dependencies, and cycles.

## Compatibility and tests

The declaration is additive and optional. Existing templates, workflows,
payloads, and metadata fields are unchanged. Templates without
`metadata.dependencies` continue to run as before.

The acceptance suite covers three dependency chains: a fully successful chain,
a chain whose middle probe does not match, and a chain with a missing
dependency. It also compares scheduled results with a manual round-by-round
model and verifies that missing dependencies are reported as unverified:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```
