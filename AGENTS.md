# Rules for coding agents

## Validate before you write (TypeScript 7.1)

This project uses TypeScript 7.1 and its programmatic compiler API. Before you edit `*.ts` / `*.tsx` files, validate the proposed change in memory and only write when it passes.

1. Build a proposal JSON file with the full new content of each file you want to change:

```json
{ "src/example.ts": "<complete new file content>" }
```

2. Run the speculative check. It type-checks the proposal against the real project without touching any file:

```bash
npm run check:proposal -- proposal.json
```

3. If it fails, read the diagnostics, fix the proposal and run it again. Do not write the file while the check reports errors.
4. When it passes, apply the changes and run the normal `typecheck` and tests.
5. Delete `proposal.json` afterwards and never commit it.

`--json` gives machine-readable diagnostics. Exit codes: 0 = no new type errors, 1 = new type errors, 2 = bad usage.

## General rules

- Keep the existing stack and scripts. No new paid services and no keys in the repo.
- No fake or simulated data. If a source fails, show the real error or an honest empty state.
- Run the tests before you say the work is done, and report the real numbers.
