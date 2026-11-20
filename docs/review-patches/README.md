# Review patches

Uncommitted work left in a worktree by a reviewer, kept for the record.
These patches are not applied on any branch.

- `2026-11-20-reviewer-audit-resume.patch`: a reviewer's repair of the
  audit logger's resume path, left uncommitted on
  `filler/safety-integrated` at 8cda2d3 when its run stopped on a tool
  failure. Its finding is real: at 8cda2d3 a logger that finds its log
  truncated, replaced or rewritten re-reads the tail and keeps
  appending, so `Verify` passes with entries missing. The repair was not
  taken as written: it re-verifies the whole log on most appends when
  several servers share one log (quadratic), and after any rotation every
  running server refuses to log until restarted. The replacement design
  is in `docs/safety-integration-2026-11-20.md` ("Audit log integrity").
  The patch applies to 8cda2d3 with `git apply`.
