# Security gates

Run the local part before you push:

```bash
npm run security:local
```

That runs the typecheck, the tests, the agent policy gate and the SBOM build.

The full gate set runs in CI (`.github/workflows/ci.yml`):

| Job | Tool | Fails on |
|---|---|---|
| `sast` | Semgrep, default and Node.js packs | ERROR severity finding |
| `supply-chain` | `npm audit`, `tools/security/sbom.mjs`, Trivy on the SBOM | HIGH or CRITICAL runtime advisory; CRITICAL CVE in a component |
| `dast` | ZAP baseline against the built app | Medium or higher finding |
| `secrets` | gitleaks | A secret in the diff |
| `self-healing` | Backdoor Guardian, governance report, deploy dry run | A critical guardian check; a missing ASI risk; a deploy that starts with a bad database URL |

Read `docs/SECURITY_ARCHITECTURE.md` for the design and the limits.
