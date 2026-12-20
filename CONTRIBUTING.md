# Contributing

1. Open an issue with expected behavior and a minimal reproducer.
2. Add a failing regression test before implementation.
3. Preserve unsupported Python syntax explicitly; never silently approximate it.
4. Run the Rust and Python checks documented in README.
5. State assumptions and semantic limitations in every pull request.
6. Never commit secrets, tokens, private customer code, or generated binaries.

An SMT result is not a source-level proof unless the program semantics and obligation encoding are independently justified.
