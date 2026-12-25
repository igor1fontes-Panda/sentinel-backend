# Continuous and autonomous security — Sentinel Atlas backend

This document explains the security that runs by itself: on each commit, before
production, and at runtime. Every status in the reports comes from a real check.
No result is invented.

## 1. Where each control lives

| Layer | Control | File |
|---|---|---|
| Commit | SAST with Semgrep, ERROR severity blocks the merge | `.github/workflows/ci.yml` (job `sast`) |
| Commit | Secret scan with gitleaks | `.github/workflows/ci.yml` (job `secrets`) |
| Commit | Typecheck, smoke tests, guardian and deploy dry run | `.github/workflows/ci.yml` (jobs `test`, `self-healing`) |
| Dependency | `npm audit` blocks HIGH and CRITICAL in runtime packages | `.github/workflows/ci.yml` (job `supply-chain`) |
| Dependency | CycloneDX SBOM from the real lockfile, kept as an artifact | `tools/security/sbom.mjs` |
| Dependency | Trivy blocks CRITICAL vulnerabilities in the SBOM components | `.github/workflows/ci.yml` (job `supply-chain`) |
| Pre-production | DAST with ZAP automation against the built app; High findings block | `.github/workflows/ci.yml` (job `dast`) |
| Runtime | Default-deny guard, write auth, probe paths | `src/middleware/backdoorGuard.ts` |
| Runtime | Backdoor Guardian: routes, env flags, CORS, JWT, targets | `src/services/backdoorGuardian.ts` |
| Runtime | Circuit breaker: fail fast while the API recovers | `src/services/circuitBreaker.ts`, `src/middleware/resilience.ts` |
| Runtime | Agent governance and kill switch (ASI01–ASI10) | `src/services/agentGovernance.ts`, `config/agent-policy.json` |
| Runtime | WhatsApp scam analyzer: rules, RDAP, DNS, geolocation, OpenPhish, optional URLhaus | `src/services/whatsappGuard.ts` |
| Deploy | Database check before the build, rollback after a bad deploy | `tools/deploy.mjs` |

## 2. The commit gate

1. `npm run typecheck` and `npm test` must pass.
2. Semgrep scans `src` and `tools` with the default and Node.js rule packs.
   A finding at ERROR severity stops the job.
3. gitleaks scans the diff for secrets.
4. `tools/security/sbom.mjs` builds the SBOM from `package-lock.json`.
   The gate fails when the SBOM has fewer than 10 components, because that
   means the lockfile changed shape — not that the app is safe.
5. `tools/security/agent-policy-check.ts` runs the same validator the backend
   uses. CI and runtime cannot disagree about the agent policy.
6. Trivy reads the SBOM and fails on a CRITICAL vulnerability.

Run the local part with one command:

```bash
npm run security:local
```

## 3. Pre-production (DAST)

The `dast` job builds the exact commit, starts it in production mode with no
database, waits for `/api/health`, and runs the ZAP baseline scan. A **High**
finding fails the job (`-m 3` and `fail_action: true`). Medium and Low findings
stay in the report but do not block every push. Accepted noise lives in
`.zap/rules.tsv` with a reason on each line.

The scan runs against a real server of this commit. It does not run against the
live service.

## 4. Agent governance (OWASP Top 10 for Agentic Applications 2026)

The policy file `config/agent-policy.json` is the control plane. Agents cannot
change it at run time: only a reviewed commit can.

| Risk | Control in this backend |
|---|---|
| ASI01 Agent Goal Hijack | The run goal must match the operator goal, or the run is reverted |
| ASI02 Tool Misuse | Per-agent tool allowlist, plus a blocked list with no exception |
| ASI03 Identity and Privilege Abuse | Each agent has its own tools and an outbound byte budget |
| ASI04 Agentic Supply Chain | The policy file is validated on each report and in CI |
| ASI05 Unexpected Code Execution | No agent holds shell, exec or eval; CyberChef has no eval |
| ASI06 Memory and Context Poisoning | Outside input without a check is reported |
| ASI07 Insecure Inter-Agent Communication | MCP needs a signed JWT and an https endpoint |
| ASI08 Cascading Failures | Step budget, spawn depth limit, failed-child limit, isolate action |
| ASI09 Human-Agent Trust Exploitation | Publish, send and tool-run actions need a person |
| ASI10 Rogue Agents | Registry check, kill switch, and a critical finding stops every run |

### How to read it

```bash
GET /api/security-tools/governance      # admin or analyst JWT
```

The answer has one check for each ASI risk, a summary, the last runs, and the
circuit breaker state.

### The external control plane

Two handles sit outside the agents:

1. `AGENT_KILL_SWITCH=true` in the host environment (Render dashboard).
   It wins over everything and stops every agent run.
2. `POST /api/security-tools/governance/kill-switch` with `{"engaged": true}`,
   admin only, written to the audit log. It resets when the service restarts.

The Backdoor Guardian lock is a third handle: while a critical check fails,
security tool runs answer 503.

## 5. WhatsApp scam defense

The backend exposes `POST /api/whatsapp/analyze` for text the user chooses to
paste from a WhatsApp message. It needs a JWT and `consent: true`. The analyzer
runs a local rule engine, extracts links, phone numbers, email addresses and
crypto wallets, and traces each link with RDAP, DNS, IP geolocation and the
keyless OpenPhish feed. URLhaus is optional and needs a free `ABUSECH_AUTH_KEY`.

The report returns a 0–100 score, a verdict, the reasons, the public
infrastructure trace, safety actions and a legal disclaimer. It never contacts a
sender and never identifies a person. `Sentinel` is the guardian persona and
`ScamBot` is the team bot. `config/agent-policy.json` registers
`whatsapp-guardian` and `scam-bot`. The full design, research and limits are in
`docs/WHATSAPP_SCAM_DEFENSE.md`.

## 6. Self-healing

| Event | What happens without a person |
|---|---|
| A critical guardian check fails | Tool runs stay locked until the check passes |
| 25 or more real 5xx answers in 60 s | The API breaker opens; calls get 503 with `Retry-After`; after 30 s one probe runs; a good probe closes it |
| A bad `DATABASE_URL` in `.env` | `npm run deploy` stops with exit 1 before the build |
| The new deploy is live but unhealthy | `npm run deploy` rolls back to the last live deploy and checks again (exit 3) |
| The build fails | The last live version keeps serving; the script prints the app log lines |

Turn the rollback off with `DEPLOY_AUTO_ROLLBACK=0`.

## 7. Challenge of this change

A real review has to say where this can hurt. These are the weak points:

1. **The DAST job costs minutes and can block a good commit.** The gate now
   fails on High only, so header and version noise does not stop every push.
   Each new noisy rule still needs a line in `.zap/rules.tsv` with a reason, or
   the report becomes noise and people ignore it.
2. **Semgrep can block on a false positive.** The gate uses ERROR severity only,
   which keeps the noise low, but a new rule pack can still surprise a commit.
   The fix is a rule exclusion with a comment, never a lower severity.
3. **`npm audit` blocks on an advisory you cannot fix today.** A transitive HIGH
   advisory with no update path stops the build. The honest options are an
   override, a documented exception in this file, or removing the package. Do
   not remove the gate.
4. **The breaker can trip on a burst of client errors.** It counts real 5xx only,
   and the health path is exempt, but a database outage opens it and the API
   answers 503 for up to 30 s after the database returns. That is the trade:
   fast failure instead of a slow queue.
5. **The kill switch is in memory.** A restart releases it. The durable handle
   is `AGENT_KILL_SWITCH` on the host; the endpoint is the fast handle.
6. **Governance watches recorded runs, not live model traffic.** The backend has
   no agent runtime of its own. The report is only as good as the runs that
   report themselves. It is not a replacement for agent-side tracing.
7. **The ASI mapping is a control map, not a certification.** A passing report
   says these checks pass. It does not say the agents are safe.
8. **Auto-rollback needs an earlier live deploy.** On the first deploy there is
   none, and the script says so. A wrong env var is not fixed by a rollback.
9. **Trivy reads the SBOM, not the image.** It finds known CVEs in the packages.
   It does not find a bad Dockerfile. Image scanning and a signed image are the
   next step, and they need a registry.

## 8. What this does not do

- No exploit runs, no payloads, no live packet capture. The tools stay read-only
  and allowlisted.
- No automatic reading of WhatsApp chats and no contact with a sender. The
  WhatsApp analyzer works only on text the user pastes.
- No secret is printed, committed or sent to the API. Reports show names only.
- No test writes to the production database.
