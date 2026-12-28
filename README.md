# Optyk Fides

_Find secrets committed to code, and whose they are_

Optyk Fides is a secret-scanning tool designed to sift through code repositories to identify secrets that have been accidentally committed.

It is built on [Tyran](https://github.com/mabel-dev/tyran), the regex engine of [Opteryx](https://opteryx.app): RE2 syntax, matched over bytes in linear time, so no file can make a rule hang.

## Features

- Scans recursively through all files in a repository
- Rules are a plain TOML file you can read, change or replace
- Can be easily integrated into CI/CD pipelines
- Reports what matched, not just that something did - rule, pattern, position and a redacted preview
- Annotates the offending lines in the GitHub UI when run as an Action
- Says whose credential it is, where it can: key ids, service account, project, host, bucket
- Optional JSON report (`--json report.json`) and table rows (`--records rows.jsonl`)

## What a Finding Looks Like

~~~
FAIL AWS Access Key ID                        config/settings.py:34:15
     rule AWS_KEY_ID | aws identifier | pattern $aws_access_key | importance high
     matched AKIA************MPLE (20 chars, redacted)
~~~

Each finding names the rule that fired (`AWS_KEY_ID`), the provider and kind of
credential, the specific pattern within the rule (`$aws_access_key`), and the
`file:line:column` of the match. The matched value is always redacted - Fides
never copies a live credential into a build log.

Rules with an `importance` of `medium` or lower are reported as `WARN`, are not
listed unless `--verbose` is set, and never fail the scan. Everything else is a
`FAIL`. A summary at the end counts what was scanned and groups the failures by
type.

## Rules

There is one rule per provider and kind of credential, such as `AWS_KEY_ID`,
`AWS_SECRET`, `GCP_SECRET` and `GITHUB_SECRET`, plus generic rules for formats
no single vendor owns: `PRIVATE_KEY`, `JWT` and `CONNECTION_STRING`. There is
no generic "random-looking string" rule: it flagged lock-file hashes, encoded
test data and long identifiers far more often than secrets, and it can never
say whose credential it found. Each rule's meta gives its `provider` and its
`kind`:

- `secret`: grants access on its own. Rotate it.
- `identifier`: names a credential without being one, such as an AWS access key
  id or a service account key id. A secret is rarely far away, and it is what
  ties a finding to an account. These rules end in `_KEY_ID`.

Fides matches each file once, then looks again at each line that had a hit, so
a rule that excludes something (a digest, a documentation placeholder) does so
within the match it is about, never across the whole file.

### Writing Your Own

The rules are in [`rules/secrets.toml`](rules/secrets.toml), and the format is
described at the top of it. To use others, give `--rules-file` or `--rules-url`:

~~~toml
[ACME_SECRET]
description = "Acme API Key"
provider = "acme"
kind = "secret"
importance = "high"

[ACME_SECRET.patterns]
acme_key = '''\bacme_[0-9a-f]{32}\b'''
acme_assignment = { match = '''(?i)acme_token\s*=\s*"[^"]{8,64}"''', unless = ["placeholder"] }

[ACME_SECRET.exclusions]
placeholder = '''(?i)changeme'''
~~~

Patterns use [Tyran's syntax](https://github.com/mabel-dev/tyran/blob/main/docs/syntax.md).
A mistake in a rules file stops the scan with an error naming the rule. YARA
rules, which Fides used before, are not read.

## Whose Credential Is It?

Each finding carries the identifiers that say whose credential it is. Fides
never records the secret itself, only what is around it:

- **structure**: read from the credential or the document it sits in. An AWS
  access key id, the user and host of a connection string, and for anything in
  a Google service account key file, that file's key id, `client_email` and
  `project_id`. A match on one of these is exact.
- **context**: found in the five lines either side. Google Cloud project ids,
  service account emails, `gs://` and `s3://` buckets, AWS account ids from
  ARNs, and the variable the secret is assigned to. A match on one of these is a
  lead, not proof.

With `--verbose` they are listed under each finding:

~~~
FAIL Private Key                              keys/deployer.json:5:19
     rule PRIVATE_KEY | generic secret | pattern $PKCS8_private_key | importance high
     matched ----************---- (27 chars, redacted)
     identifies gcp_service_account_key_id 0123...4567 (structure)
     identifies gcp_service_account_email deployer@acme-prod-1234.iam.gserviceaccount.com (structure)
     identifies gcp_project_id acme-prod-1234 (structure)
~~~

## Reports

`--json report.json` writes the scan as one document. It is versioned by
`schema_version` (now `1`): a field is never renamed or given a new meaning
without bumping it. Alongside the findings it records when the scan ran, a hash
of the ruleset, and the repository, commit and ref, from GitHub Actions'
variables in a workflow and from git otherwise. A repository is always written
without credentials, and GitHub remotes as `owner/name`.

Each finding has an `id` that stays the same while the same leak stays in the
same file, even as lines around it move, so scans can be compared.

`--records rows.jsonl` writes the same scan as table rows, one per finding per
identifier, with the columns declared in [`record-schema.json`](record-schema.json).
A scan with no findings still writes one row. The line's context is left out of
the rows: a table is kept longer and read more widely than a build log.

## Saving Scans to Opteryx

Optional, and off unless you set `save-to`. With it, every scan becomes rows in an
[Opteryx](https://opteryx.app) dataset, the same rows `--records` writes: one per finding per
identifier. Failing scans are saved too, and a scan with no findings writes one row with empty
finding columns, so every scan leaves a record.

~~~yaml
jobs:
  fides:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write    # Fides signs in to Opteryx with the job's OIDC token
    steps:
      - uses: mabel-dev/optyk-fides@main
        with:
          save-to: acme.security.fides_scans
~~~

**No secret.** Fides exchanges the job's GitHub OIDC token for an Opteryx access token
([credential-less authentication](https://docs.opteryx.app/docs/guides/oidc-authentication)).
Set up once:

1. Pick or create the Opteryx client that writes the rows, such as a service account.
2. Grant it permission to create or write the dataset. The collection (`acme.security` above)
   must already exist: an upload creates datasets, not collections.
3. Register your repository against that client as a federated credential, with provider
   `github`, the repository's numeric id (`gh api repos/OWNER/NAME --jq .id`) and, since it
   grants write, `job_workflow_ref` pinned to the workflow file and branch.
4. Give the job `permissions: id-token: write`.

If your organization is bound as a whole, also set `save-as` to that client, so only its
bindings are considered.

**The verdict doesn't depend on it.** The save runs after the scan, in its own step, and never
changes the result. If the save fails (no OIDC permission, no binding, no grant, the service
down), the step still passes or fails exactly as it would have, a warning annotation and the
job summary say why the rows weren't saved, and the `saved` output is `false`. To require the
record, fail on it:

~~~yaml
      - uses: mabel-dev/optyk-fides@main
        id: fides
        with:
          save-to: acme.security.fides_scans
      - if: ${{ !cancelled() && steps.fides.outputs.saved != 'true' }}
        run: |
          echo "::error::Fides' scan was not saved"
          exit 1
~~~

The dataset is created on the first save and appended to after that. Its columns are declared
in [`record-schema.json`](record-schema.json):

| Column | Type | |
| --- | --- | --- |
| `scanned_at` | TIMESTAMP | when the scan ran (UTC) |
| `verdict` | VARCHAR | `fail` or `pass`, for the whole scan |
| `ruleset` | VARCHAR | a hash of the rules the scan ran |
| `repository`, `commit_sha`, `ref`, `workflow` | VARCHAR | the run's GitHub context |
| `run_id`, `run_attempt` | INT64 | the run's GitHub context |
| `finding_id` | VARCHAR | stays the same while the same leak stays in the same file |
| `file` | VARCHAR | the file, relative to the repository |
| `line_number`, `column_number` | INT64 | where the match starts |
| `rule`, `provider`, `kind`, `description` | VARCHAR | what was found: see [Rules](#rules) |
| `importance`, `severity` | VARCHAR | the rule's importance, and `error`, `warning` or `ignored` |
| `pattern` | VARCHAR | the pattern within the rule that matched |
| `match_redacted`, `match_length` | VARCHAR, INT64 | the redacted match and its length |
| `ignored_by` | VARCHAR | the allowlist entry that excused it, if any |
| `identifier_type`, `identifier_value`, `identifier_source` | VARCHAR | one identifier: see [Whose Credential Is It?](#whose-credential-is-it) |

The secret is in none of them, and neither is the line it sits on.

## Known Public Credentials

Some credentials are structurally real but belong to nobody - AWS's documented
SigV4 example pair, Azurite's fixed emulator key. Any repo with a test that
exercises those vendors contains them.

Fides does not pretend it never saw them. `KNOWN_PUBLIC` (`importance = "ignored"`)
matches these values; the other rules still run against the line, and their
findings are downgraded to `SKIP` and tagged with the allowlist entry that
excused them:

~~~
SKIP AWS Access Key ID                        tests/unit/connectors/test_s3_filesystem.py:34:15
     rule AWS_KEY_ID | aws identifier | pattern $aws_access_key | importance high
     ignored by KNOWN_PUBLIC ($known_public_aws_example_id)
     matched AKIA************MPLE (20 chars, redacted)
~~~

The count always appears in the summary, even without `--verbose`:

~~~
  ignored        1 known public (KNOWN_PUBLIC ($known_public_aws_example_id))
~~~

This matters because a pattern that is valid but wrong never raises - it just stops
matching. Excluding these values inside a rule condition would make "we
recognised AWS's example key" and "`$aws_access_key` is broken and matches
nothing" produce identical output. Reporting the suppression keeps the two
distinguishable. Ignored findings do not fail the build and are not annotated
in the GitHub UI.

To allowlist a value in your own copy, add a pattern named `known_public_*` to
`KNOWN_PUBLIC`.

## Installation

Optyk Fides runs as a GitHub Action, on Linux or Apple silicon runners. To run it yourself you need
Python 3.11 or later, on Linux or an Apple silicon Mac: Tyran has no Windows or Intel Mac build. See the example below to add it to a workflow.

## Example GitHub Action Configuration

~~~yaml
# fides.yaml

name: Optyk Fides

on: [push, pull_request]

jobs:
  fides:
    runs-on: ubuntu-latest
    steps:
      - name: Run Optyk Fides
        uses: mabel-dev/optyk-fides@main
~~~

## Example Output

<img src="result-screen.png" width="1206px"/>

## License 

[Apache 2.0](https://github.com/joocer/fides/blob/main/LICENSE)