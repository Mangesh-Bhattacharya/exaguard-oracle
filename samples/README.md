# Samples

`exaguard scan --demo` uses the synthetic bundle in
`exaguard/data/demo/`, which ships inside the package.

To produce an example report for yourself:

```bash
exaguard scan --demo --no-ai -f html -o samples/demo-report.html
exaguard scan --demo --no-ai -f md   -o samples/demo-report.md
```

Those files are not committed: generate them locally so they always match the
version of the control library you have.
