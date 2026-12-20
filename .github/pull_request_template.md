## Change summary

## Regression test
- [ ] Added a test that failed before the change.

## Semantic scope
- [ ] Supported subset and assumptions are documented.
- [ ] Unsupported constructs remain explicit.
- [ ] No unsupported proof or security claims are introduced.

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --workspace`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `pytest -q`
- [ ] `ruff check --select E,F python tests`

## Safety
- [ ] No secrets or private user data included.
- [ ] No automatic patch execution or merge behavior introduced.
