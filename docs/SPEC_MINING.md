# Issue specification mining

The optional `spec-mining` issue label triggers a GitHub Actions workflow that reads the issue body as plain text and emits a JSON artifact of narrow numeric-constraint candidates.

This workflow:
- does not execute issue content;
- does not call an LLM or external API;
- does not write comments, labels, files, or pull requests back to the repository;
- preserves matched evidence text;
- marks every candidate as low-confidence and requiring human confirmation.

The current grammar recognizes only simple statements such as `count must be at least 2`, `count must be less than 10`, and `offset must not be negative`. It is not general natural-language understanding and must not be used to infer authoritative specifications automatically.
