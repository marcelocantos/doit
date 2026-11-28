# Integrator 41 audit intake — 2026-11-28

This is ledger and file work only. No builds, tests, gates, Pueue tasks, merges, daemon operations or remote Git actions ran. Findings are report-backed readings, not fresh reproductions. Unlabelled operational documentation contradictions were classified medium at intake; cosmetic wording and explicitly low findings were not promoted. No target was achieved.

Owner decisions and live-use holds: T69, T73, T74, T76; the new T80/T81/T82 oracle slices depend on T76. No policy choice was made. Context-only verdict notes do not choose those contracts.

Integrator 40’s held ledger fragment was successfully retried. T8/T10/T14/T20/T21/T24/T30 reopened; stale T63 set aside; T48.12 repaired. T17’s intentional architecture substitution stays achieved. T69/T73/T74/T76 were not patched. T80/T81/T82 require the owner’s T76 decision and forbid executing classified inputs for their verdict oracle. No security fix was implemented.

## Filed findings

| Target | Desired state |
|---|---|
| 🎯T78 | Published documentation accurately states the contract for “The disabled dangerous tier does not gate a command” |
| 🎯T79 | Published documentation accurately states the contract for “A Level 3 allow runs with no elicitation” |
| 🎯T80 | Regression coverage for “An approved script's body is judged, not only its argument vector” rejects the cited wrong behavior |
| 🎯T81 | Regression coverage for “A learned deny and a model deny survive an approved wrapper” rejects the cited wrong behavior |
| 🎯T82 | Regression coverage for “Unknown-word text inside one argument hides a later literal deny” rejects the cited wrong behavior |
| 🎯T83 | Regression coverage for “The shell-words property cannot fail when its oracle fails” rejects the cited wrong behavior |
| 🎯T84 | Regression coverage for “The composite Level 2 test asserts nothing” rejects the cited wrong behavior |
| 🎯T85 | Regression coverage for “A raced script approval passes when nothing was allowed” rejects the cited wrong behavior |
| 🎯T86 | Regression coverage for “A pipeline of an unapproved script is not required to be refused” rejects the cited wrong behavior |
| 🎯T87 | Regression coverage for “Two tests named for a check do not perform it” rejects the cited wrong behavior |
| 🎯T88 | Regression coverage for “--retry on a permanent delete is not checked at the engine boundary” rejects the cited wrong behavior |
| 🎯T89 | Regression coverage for “The release gate does not test the binary it publishes” rejects the cited wrong behavior |
| 🎯T90 | Published documentation accurately states the contract for “Permanent rm covers directory changes and names made to mean rm” |
| 🎯T91 | Published documentation accurately states the contract for “The engine reads the command the way sh will” |
| 🎯T92 | Published documentation accurately states the contract for “An approved script is a second human approval, and the body is not read” |
| 🎯T93 | Published documentation accurately states the contract for “Learned policy is learned-policy.yaml under ~/.config” |
| 🎯T94 | Published documentation accurately states the contract for “--retry is an engine field, not a flag” |
| 🎯T95 | Published documentation accurately states the contract for “A rules: block in the user config replaces the defaults” |
| 🎯T96 | Published documentation accurately states the contract for “Script approval is the interpreter plus the bytes” |
| 🎯T97 | Published documentation accurately states the contract for “Open-work pointers name files and gaps the tree has passed” |

## Ledger verdicts

Changed existing records: . Stale/duplicate rows already set aside retain that verdict; achieved-in-code rows were not achieved on an unrun check.

## Source reports

- filler/audit-tests-2026-11-28; mcp:launch:dc442f41b7caaea40d5d47ae2b43c3940a91d23e288687e0046a394b3e7845f2. Reports: `doc-drift-2026-11-28.md`, `test-honesty-2026-11-28.md`. Copied from committed blobs without changing report bytes.
- filler/audit-ledger-2026-11-28; mcp:launch:5f0d074257df3439fb8886d7e902ca2f7b5eac35cc9cf1ba9ad6ae68bf502ace. Reports: `ledger-2026-11-28.md`. Copied from committed blobs without changing report bytes.

Ledger structural validation completed without errors; advisory graph warnings remain where reported. No command checks were executed.
