# 06 — Release, Versioning & Maintenance

## 1. Semantic Versioning Policy

Consumers pin `rmod-console` to an explicit GitHub release tag (`tag = "vX.Y.Z"`):

- **Patch (`v1.0.x`):** Bug fixes, security hardenings, non-breaking doc/CSS/JS improvements, additive helper functions, and new optional builders.
- **Minor (`v1.x.0`):** New optional Cargo features, new built-in pages/widgets, new inline SVG icons, or upgrading the pinned `rmod` git tag.
- **Major (`v2.0.0`):** Breaking changes to public function signatures, removed features, or incompatible vault ciphertext format changes.

---

## 2. Mandatory Pre-Release Verification Matrix

Before tagging any release, run `./.taskfile check && ./.taskfile test` (executed automatically by `./.taskfile upload`), which verifies:

1. `cargo check --all-features`
2. `cargo clippy --all-targets -- -D warnings` across **all 6 feature combinations**:
   - default (`oauth-google`, `twofa-mattermost`, `ui-shell`, `self-hosted-daisyui`)
   - `--all-features` (adds `datastar`, `totp`)
   - `--no-default-features` (core middleware + guards + cookie/vault/otp)
   - `--no-default-features --features "ui-shell"` (CDN DaisyUI mode)
   - `--no-default-features --features "ui-shell,datastar"`
   - `--no-default-features --features "totp"`
3. `cargo fmt --check` (enforcing `rustfmt.toml`: `max_width = 140`, `use_small_heuristics = "Max"`)
4. Single-threaded `cargo test -- --test-threads=1` (unit tests + live HTTP `tests/integration.rs`) across `--all-features`, `--no-default-features`, and `--no-default-features --features "ui-shell"`.
5. `Cargo.toml` guard: `rmod` MUST point to a published `git = "...", tag = "v..."` (never a local `path = "../rmod"`).

---

## 3. Publishing a Release (`./.taskfile upload`)

```bash
# Preview the release plan without modifying git or GitHub
./.taskfile upload --dry-run

# Interactive release:
# 1. Saves uncommitted work via `sq git -s` if needed
# 2. Queries GitHub API for latest release/SemVer tag & recommends next patch version
# 3. Prompts for target version (e.g., 1.0.1)
# 4. Bumps Cargo.toml & syncs tag examples in README.md, docs/GUIDE.md, and md/*.md (preserving 0644 perms)
# 5. Runs full feature-matrix check & test
# 6. Commits & pushes via `sq git -s` (verifying remote HEAD parity)
# 7. Creates & publishes GitHub Release vX.Y.Z with auto-generated release notes
./.taskfile upload
```

---

## 4. Synchronizing Documentation on Every Change

Whenever public APIs, security invariants, Cargo features, CSS tokens, or the pinned `rmod` tag change, update **all** of the following in the same commit:

1. Relevant specification file(s) in `md/01`–`md/06` and `md/README.md`.
2. Printable PDF guide `docs/rmod-console-guide.pdf` (rebuilt via the PDF generator and visually inspected).
3. Quickstart `docs/GUIDE.md`, `README.md`, `AGENTS.md`, and `examples/minimal_console.rs`.
4. Unit tests and live HTTP assertions in `tests/integration.rs`.

---

## 5. Upgrading a Consuming Console (`bastiq-console`, `supervise-web`, etc.)

1. Update `rmod-console` (and `rmod` if bumped) to the matching release tag in the consumer's `Cargo.toml`:
   ```toml
   rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.47" }
   rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1" }
   ```
2. Run the consumer's `./.taskfile check && ./.taskfile test` and verify zero Clippy warnings and green release builds.
3. Review the GitHub Release notes for any new recommended helpers (e.g., `verify_callback_and_exchange`, `html_with_cookies`, `|js_script`, `.console-card`/`.console-table`).
