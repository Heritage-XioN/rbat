# Contributing to RBAT

First off, thank you for taking the time to contribute to RBAT! We welcome contributions from everyone.

To ensure a productive and welcoming community, please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## How Can I Contribute?

### Reporting Bugs
* Check the existing issues to see if the bug has already been reported.
* If not, open a new issue. Include a clear title, detailed description, steps to reproduce, and the expected vs. actual behavior.

### Suggesting Enhancements
* Open an issue describing the proposed feature, why it is useful, and how it should work.

### Submitting Pull Requests (PRs)
1. **Fork the Repository**: Create a fork of the project on GitHub.
2. **Clone Locally**: Clone your fork to your development machine.
3. **Create a Branch**: Use a descriptive branch name (e.g., `feature/add-yara-rules` or `bugfix/issue-123`).
4. **Implement & Test**: Write clean, thoroughly documented code adhering to our codebase documentation and test standards.
5. **Format & Lint**:
   * Run `cargo fmt --all` to format Rust code.
   * Run `cargo clippy --workspace --all-targets --all-features -- -D warnings` to check for common lints and errors.
6. **Run Tests & Doctests**: Ensure all unit tests and doctests pass with `cargo test --workspace` and `cargo test --doc -p rbat`.
7. **Verify Documentation Build**: Run `cargo doc -p rbat --no-deps` to guarantee zero missing documentation or broken intra-doc link warnings.
8. **Commit Changes**: Use clear, concise conventional commit messages.
9. **Run Pre-Release Validation**: Run `./scripts/validate-release.sh` locally to ensure all integration and unit tests pass.
10. **Push & Open PR**: Push to your fork and submit a PR to the `master` branch.

---

## Development Setup

The workspace is structured as a Cargo workspace containing:
- `crates/rbat`: Core static analysis engine library.
- `crates/rbat-cli`: Terminal binary executable (`rbat`) with CLI subcommands and Ratatui TUI dashboard.
- `crates/xtask`: Developer automation CLI for rule bundling (`cargo xtask bundle-rules`).
- `fuzz`: LibFuzzer targets and seed generation scripts.

### Prerequisites
- [Rust](https://rustup.rs/) (Stable 1.85+)
- System packages: `libcapstone-dev`, `libyara-dev`, `pkg-config`

### Useful Commands
- Check compilation: `cargo check --workspace --all-targets --all-features`
- Run unit and integration tests: `cargo test --workspace`
- Run documentation tests: `cargo test --doc -p rbat`
- Verify documentation generation: `cargo doc -p rbat --no-deps`
- Check specific backend: `cargo check -p rbat --no-default-features --features backend-iced`
- Build release targets: `cargo build --release -p rbat-cli --bin rbat`
- Bundle capa rules: `cargo run -p xtask -- bundle-rules`
- Run full pre-release validation: `./scripts/validate-release.sh`

---

## Documentation Standards

The `rbat` crate strictly enforces `#![warn(missing_docs)]` and `#![warn(rustdoc::broken_intra_doc_links)]`. All public items and internal engine components must be thoroughly documented according to the following standards:

### 1. Module-Level Documentation (`//!`)
Every module must begin with an extensive module-level documentation block covering:
- **Title & Summary**: High-level architectural role of the module.
- **Triage & Threat Context**: Explanation of how the module fits into binary static analysis (e.g. entropy thresholds, evasion heuristics, graph analysis).
- **Core Types / Components**: Bulleted list with markdown intra-doc links ([`TypeName`]) to principal structs and enums.
- **Working Examples**: Executable doctests (`/// ```rust`) demonstrating end-to-end module usage.

### 2. Struct and Enum Documentation (`///`)
- Provide a summary sentence followed by detailed paragraphs explaining the struct's lifecycle, mutability, and thread safety.
- Document every struct field (whether public or private) and every enum variant.
- Provide a compilable `# Examples` section showing instantiation, field access, or transformation.

### 3. Function and Method Documentation (`///`)
All functions and methods must include:
- **Summary**: A concise description on the first line.
- **Description**: Detailed explanation of algorithmic behavior, complexity considerations, or failure modes.
- **`# Parameters` / `# Arguments`**: Detailed bulleted description of each input parameter, expected ranges, and preconditions.
- **`# Returns`**: Description of return values, edge cases (e.g. empty buffers, zero values, sentinel defaults).
- **`# Errors`**: Mandatory for every function returning `Result` or `RbatResult`. Must enumerate each error variant from `RbatError` that can be produced and the exact condition triggering it.
- **`# Security Applications` / `# Heuristics`**: Include when documenting statistical or heuristic functions (e.g. entropy interpretation, code cave detection).
- **`# Examples`**: Concrete, compilable Rust doctests (`/// ```rust`). Avoid `ignore` unless the test strictly depends on external files or network access.

---

## Testing Standards

Robust testing is critical for binary analysis safety and reliability. Contributions must include comprehensive test coverage:

### 1. Unit Tests
- Every module must feature a `#[cfg(test)] mod tests` block at the bottom of the file.
- **Positive & Negative Cases**: Test standard valid inputs as well as malformed, empty, truncated, or adversarial inputs.
- **Boundary Conditions**: Test offset bounds, zero-length slices, extreme values, and overflow scenarios.
- **Serde Parity**: Any struct deriving `Serialize` and `Deserialize` must have a unit test verifying JSON round-trip consistency (`test_..._serde`).
- **Borrowed vs. Owned Equivalence**: Types with dual representations (such as `YaraMatches` and `YaraMatchesOwned`, or `AnalysisResult` and `AnalysisResultOwned`) must verify conversion accuracy and equivalence.

### 2. Documentation Tests (Doctests)
- Every code snippet in `///` and `//!` comments is compiled and executed as part of `cargo test --doc -p rbat`.
- Ensure all doctests are self-contained and run cleanly without unhandled panics or warnings.

### 3. Fuzzing Integration
- If adding or modifying parsers, deserializers, or decoders (e.g., FLIRT signature parsing, Capa rule conditions, CFG jump resolution), ensure the relevant fuzzer target in `fuzz/` is updated or new fuzz targets are added.

### 4. Verification Checklist
Before submitting a PR, ensure the following commands pass cleanly:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --doc -p rbat
cargo doc -p rbat --no-deps
```

---

## Code Style

- **Rustfmt**: Follow standard Rust formatting rules enforced by `cargo fmt`.
- **Commits**: Follow conventional commits (e.g., `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, `refactor: ...`).
- **Safety**: Prefer safe Rust abstractions. Unsafe blocks require explicit justification and invariants documented with `// SAFETY: ...`.
