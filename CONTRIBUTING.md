# Contributing to ExaGuard

Thanks for helping improve ExaGuard. It is a read-only Oracle Exadata
security assessment tool with no third-party runtime dependencies, and
contributions should keep it that way.

## Ground rules

- **Read-only stays read-only.** ExaGuard never writes to a system path,
  changes a setting, or restarts a service. Remediation text is output for a
  human to review, never executed. See `docs/SECURITY.md`.
- **Standard library only.** Runtime code must not add third-party
  dependencies; the tool is meant to run on locked-down admin hosts with no
  package installation. Dev-only tools belong in the `dev` extra in
  `pyproject.toml`.
- **Python 3.9 floor.** Code must run on Python 3.9 through 3.13 on Windows,
  macOS, and Linux. CI tests that matrix; please do not use newer-only
  syntax or APIs without a fallback.
- **Honest partial results.** If evidence is unreadable or malformed, a
  control is skipped or reported as an error, never silently passed.
- **No real rack data.** Never commit real hostnames, IP addresses, account
  names, evidence bundles, or reports. Use the bundled demo data or synthetic
  fixtures. `.gitignore` excludes `reports/`, `bundles/`, `evidence/`, and
  `*-bundle/`; do not defeat that.

## Set up and test

```bash
pip install -e .
python -m unittest discover -s tests -v
ruff check .
```

Smoke-test the CLI the same way CI does:

```bash
exaguard --version
exaguard doctor
exaguard checks
exaguard scan --demo --no-ai --fail-on none
```

## Making a change

1. Open an issue first for anything larger than a small fix, so the approach
   can be agreed before code is written.
2. Keep each pull request to one small, reviewable change.
3. Add or update tests for behaviour you change; a bug fix should include a
   test that fails without the fix.
4. If you add or change a control, update `docs/CONTROLS.md` and any test or
   documentation counts that mention the number of controls or tests.
5. Make sure the full test suite and `ruff check .` pass locally. CI runs the
   suite on Ubuntu, macOS, and Windows across Python 3.9, 3.11, and 3.13,
   plus a lint job.

## Reporting a security problem

Follow `docs/SECURITY.md`: open an issue, say in the title if it is a
vulnerability in ExaGuard itself, and leave out any real rack detail.

## Licence

By contributing, you agree that your contributions are licensed under the
MIT licence in `LICENSE`.
