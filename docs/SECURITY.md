# Security considerations for ExaGuard itself

## What ExaGuard does to a host

It reads. It runs read-only `cellcli`, `dbmcli`, `crsctl`, `ibstat`, `ss`,
`auditctl` and `ipmitool` queries and reads a handful of configuration files.
It never writes to a system path, never changes a setting, and never restarts a
service. Remediation text is output for a human to review, not executed.

## Privileges

Most controls need enough privilege to read root-owned configuration files and
to run `cellcli`. In practice that means a named admin account with sudo, or
`celladmin` on a cell. It does not need database credentials: instance
parameters come from the parameter file, not from a SQL*Net session.

If a file is unreadable the matching control is **skipped**, not failed, so
running unprivileged produces an honest partial result rather than a misleading
clean one.

## What leaves the machine

Nothing, by default.

- No network calls other than to a local model runtime on `127.0.0.1`.
- The local model receives finding metadata only — check IDs, titles,
  statuses, and the short detected/expected strings. Pass
  `--ai-include-evidence` to add raw evidence, and note that this can include
  hostnames, IP addresses and account names.
- `--ai-url` can point at a non-local server. If you do that, you are sending
  finding metadata to that server; the tool will not stop you, but it is no
  longer an offline assessment.

## Handling the output

Reports and evidence bundles are sensitive. A bundle is close to a
configuration dump of a production rack: hostnames, management IP addresses,
account names, software versions and the specific controls that are not met.
Treat it like a penetration test report.

`.gitignore` excludes `reports/`, `bundles/`, `evidence/` and `*-bundle/`.
Do not defeat that.

## Reporting a problem in ExaGuard

Open an issue at
https://github.com/Mangesh-Bhattacharya/exaguard-oracle/issues. If the problem
is a vulnerability in ExaGuard itself rather than a bug in a check, say so in
the title and leave out any real rack detail.
