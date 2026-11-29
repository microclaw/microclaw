# microclaw-core is deprecated: use `microclaw`

`microclaw-core` was the MicroClaw run protocol and shared types up to 0.31. MicroClaw 1.0 publishes **one** library crate,
[`microclaw`](https://crates.io/crates/microclaw). The protocol types are the `minimal` feature of the `microclaw` crate: no async runtime and no Agent Engine in the dependency tree.

This `0.32.0` release is the last one under this name. It contains no code: it exists so
that `cargo` and crates.io show the notice. Versions up to `0.31.0` stay available and are
not yanked, but receive no fixes.

## What to do

Replace the dependency in your `Cargo.toml`:

```toml
[dependencies]
microclaw = { version = "1", default-features = false, features = ["minimal"] }
```

Then update the paths:

| 0.31 | 1.0 |
|---|---|
| `use microclaw_core::run_protocol::X` / `runtime_event::X` | `use microclaw::X` (or `microclaw::protocol::…`) |
| `microclaw_core::{error, llm_types, text, diff, redact, injection_scan}` | removed from the public API |

The complete list of renamed and removed items is in the migration section of the SDK
guide: <https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031>
([source](https://github.com/microclaw/microclaw/blob/main/site/docs/embedding-rust.md#migrating-from-microclaw-sdk-031)).

- Crate: <https://crates.io/crates/microclaw>
- API documentation: <https://docs.rs/microclaw>
- Repository: <https://github.com/microclaw/microclaw>
