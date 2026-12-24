# Workspace Rules — rmod-console

`rmod-console` is the shared **Rust 2024** (`1.100.0` via Devbox) web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod), designed exclusively for internal management/admin web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

---

## Always Use Global Devbox Rust Toolchain (`1.100.0`)

Do **not** invoke a global/system/Homebrew `cargo`, `rustc`, `rustfmt`, or `clippy` directly when `DEVBOX_SHELL_ENABLED` is not `"1"`, and never create project-local `.cargo`/`.rustup` directories.

```bash
DEVBOX_PROJECT_CWD="$(git rev-parse --show-toplevel)" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- cargo check
./.taskfile check
./.taskfile test
```

After code changes, always verify `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo fmt --check`, and `cargo test -q -- --test-threads=1`.

---

## Scope & Design Principles

1. **Web Console UI/UX Only:** Only include patterns shared by internal management web consoles — never put headless API/proxy/cron logic in `rmod-console` (those belong in `rmod`), and never put app-specific domain logic (like Bastiq's `proxy_node` DB registry or Supervise's ClickHouse inspector) in `rmod-console`.
2. **Zero Node.js Runtime/Build Dependency:** All framework CSS, JS, and Askama shell templates compile directly into the Rust crate (`include_str!`, `askama`).
3. **Feature-Gated Optional Integrations:** Keep heavy or optional integrations behind Cargo features (`oauth-google`, `twofa-mattermost`, `ui-shell`) so consumers only pull what they need.
4. **Release Discipline (`task upload`):**
   - Before publishing a GitHub release via `./.taskfile upload`, ensure `rmod` in `Cargo.toml` points to a published `git = "...", tag = "v..."` (never a local `path =` dependency).
   - Consumers pin `rmod-console` to an explicit GitHub release tag (`tag = "vX.Y.Z"`).
5. **Conventions:** Follow `rustfmt.toml` (`max_width = 140`, `use_small_heuristics = "Max"`), annotate derived serde structs with `#[serde(crate = "rmod::serde")]`, annotate Askama templates with `#[template(path = "...", askama = askama)]`, and include the project copyright header on all `.rs` files.
