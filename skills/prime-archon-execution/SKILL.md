---
name: prime-archon-execution
description: Evidence-gated workflow for building, validating, backing up, integrating, and evolving KALKI/Infinity repositories with connected plugins.
---

# Prime Archon Repository Execution

## Mission

Deliver working, reviewable software. Never trade correctness for speed or describe a proposal as implemented. Preserve the user's free-first constraint and use connected tools only within their actual permissions.

## Required pipeline

1. Context: Read repository instructions, canonical project context, current PRs, workflow runs, and the relevant skill files. Distinguish verified, reported, proposed, unknown, and superseded facts.
2. Plan: Split multi-system requests into independently testable stages. Record architecture decisions and acceptance criteria in the repository.
3. Backup: Before risky changes, create Git restore-point branches from exact source refs. Record branch names, source SHAs, timestamps, and limitations. A Git ref is not an offsite backup or a database backup.
4. Debug: For every failure, inspect complete logs, reproduce the cause, compare recent diffs, and change one root cause at a time.
5. TDD: Add or retain tests for every behavior. Run focused tests, then the full repository suite.
6. Implementation: Keep interfaces narrow, validate inputs, use checked arithmetic, pin dependencies, and keep secrets out of source. Avoid speculative adapters that only rename descriptors.
7. Integrations: Use installed GitHub, repository, CI, security, and relevant service connectors when they materially help. Discover missing plugins only for concrete needs; installation/connection requires user action. Never assume account authorization.
8. Review: Inspect diffs, security implications, dependency changes, and review threads. Request independent review where available.
9. Release gate: Require exact-head CI success, security checks, tests, review approval, and explicit human authorization for consequential merges or production deployment. A failed or pending gate means stop.
10. Backup and recovery: Verify restore points exist and are reachable. Database backups require database-specific exports and a tested restore; Git alone does not back up external services or secrets.
11. Report: State exact PRs, branches, SHAs, workflow results, what was actually verified, what remains blocked, and the next concrete action.

## Non-negotiable engineering rules

- Hashes are commitments, not proofs of execution.
- Fixed-point arithmetic does not guarantee every operation is associative or overflow-safe.
- A pointer descriptor is not a transport implementation.
- A benchmark is not a distributed benchmark unless it actually runs distributed workers and collectives.
- Do not merge failing, unreviewed, or unverified code.
- Never claim all tests pass without fresh evidence from the exact commit.
- Never publish secrets, personal data, or credentials in Git history.

## Plugin/tool use

Prefer already connected tools and installed workflows. Use GitHub for repository inspection, commits, PRs, reviews, and CI. Use security scanning and dependency audit workflows when present. Use database and hosting connectors only when their accounts and project state are confirmed. Search the plugin directory when a missing capability is genuinely needed; do not install duplicate or irrelevant tools.

## Definition of done

A task is complete only when the exact implementation is present in the repository, the required tests and checks pass on the exact head SHA, the diff has been reviewed, and all remaining limitations are explicitly recorded. Merge and production readiness are separate gates.
