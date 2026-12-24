# Agent instructions: aurlens

A Rust command-line tool for Linux that reviews AUR build recipes without running them. `README.md` says what
it does; `docs/design.md` and `docs/threat-model.md` say why. Read both before changing rules or snapshots.

## Commands

```sh
cargo build --locked --release
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
.agents/skills/verify-aurlens/scripts/verify.sh run    # real scans, end to end
```

CI runs all of these, and the tests again on Rust 1.85.0. If `cargo` is not on `PATH`, the
`verify-aurlens` skill (`.agents/skills/verify-aurlens/SKILL.md`) says where this workspace keeps it.

## Rules

- Never execute, source or build anything from a package under review, in the tool or while testing it.
  The flagged example in `examples/` is inert text and must stay so.
- A clean report means "no findings within the stated coverage". Never word it as "safe".
- Reports are read by other programs: treat JSON fields and exit codes as an interface. Keep `schemas/` in step
  with the reports, and `docs/rules.md` with the rules.
- After changing the scanner, the AI client, reports or commands, run the `verify-aurlens` skill.
- The Shelly integration is an experimental patch. Do not touch the installed Shelly.
- The repository is public: no keys, private paths or personal details.
