# Threat model

## Assets
- Source code and repository integrity
- Correctness of generated obligations and proof reports
- GitHub credentials and CI permissions
- Maintainer trust

## Untrusted inputs
- Public issue bodies, comments, pull requests, and attachments
- Model-generated code or specifications
- Third-party dependencies and build scripts

## Required controls
- Treat issue text as inert data; never evaluate it.
- Use least-privilege workflow permissions.
- Do not expose write tokens to untrusted pull-request code.
- Do not execute arbitrary repository or issue-provided code in privileged jobs.
- Keep model suggestions separate from solver results.
- Require human review for contracts, patches, and merges.
- Fail closed on unsupported syntax, incomplete models, solver UNKNOWN, and timeouts.

## Current limitations
This project is not a sandbox, does not provide a complete Python semantic model, and must not be used as a security boundary or trusted automatic repair system.
