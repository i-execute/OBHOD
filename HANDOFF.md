# FULL OBHOD worktree snapshot for the push agent

## User instruction

Include the complete repository tree from this archive. Do not discard documentation, evidence, or logs as "agent clutter". In particular keep `HANDOFF.md`, `GOAL.md`, `IDEAS.md`, `NOTES.md`, `PROGRESS.md`, `ATTEMPTS.md`, `docs/`, `evidence/`, and `*.log` files. All of those are present in this archive.

## Source state

- Local source branch: `feat/serverless-subscription-fallback`
- Local source HEAD: `ff9291e`
- This is a snapshot of the full current working tree, including tracked modifications, untracked files, and the two deletions listed in `DELETIONS.txt`.
- The source checkout contains pre-existing broad WIP. Do not reset it, replace it with public `main`, or silently prune its files.
- `.git` metadata, generated caches, and local credential/private-key files are intentionally omitted. This is a source snapshot, not a Git bundle.

## Apply to the pushed branch

The other agent reported `feat/serverless-subscription-fallback` at `60c0f71`, based on `ff9291e`. If applying this snapshot there, add/preserve all project files listed above, apply `DELETIONS.txt`, and make a follow-up commit on the same branch. Do not force-push, rebase on `main`, or open a PR without the user's instruction. The reported 48-commit divergence from `main` is a real reason to hold off on a PR.

`BOT/inline.py` and `tools/obhod_protection.baseline.json` are protected WIP. Do not reset or reseal them to hide changes. Watchdog verification passed on the source snapshot.

## Checks on the source snapshot

- `pytest -q`: passed
- `pyflakes BOT`: passed
- `python -m compileall -q BOT tests`: passed
- `python tools/i18n_audit.py`: 0 catalog issues, 0 missing static keys, 0 unused keys
- watchdog `verify`: protection intact
- watchdog `policy`: passed
