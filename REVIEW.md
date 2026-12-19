# Review Guidelines

These guidelines define what reviewers (human or automated) should flag in this repository.

## Important / Blocker

The following are serious failures and are never acceptable:

- **Blocker**: Leaking credentials or tokens.
- **Blocker**: Breaking sandbox isolation or security boundaries.
- **Blocker**: Modifying frozen eval datasets or `eval/frozen_thresholds.json` without explicit authorization.
- **Blocker**: Deleting tests, weakening assertions, lowering coverage thresholds, or removing CI steps just to make checks pass.

## Review rules

- Every behavioral defect finding must include `file:line` evidence.
- If an issue belongs to a broader pattern, call it out so all occurrences are fixed together.
- Skip lockfiles, generated artifacts, and checks already enforced automatically by CI.
- Label pure style or naming suggestions as `Nit`.
- Cap `Nit` findings at 5 per review.
