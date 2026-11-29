# microclaw-engine is deprecated: use `microclaw`

`microclaw-engine` was the MicroClaw Agent Engine up to 0.31. MicroClaw 1.0 publishes **one** library crate,
[`microclaw`](https://crates.io/crates/microclaw). The Agent Engine is now an internal module of the `microclaw` crate. It has no public module tree of its own any more: build and drive it through `microclaw::MicroClaw::builder()`, which the default `standard` feature provides.

This `0.32.0` release is the last one under this name. It contains no code: it exists so
that `cargo` and crates.io show the notice. Versions up to `0.31.0` stay available and are
not yanked, but receive no fixes.

## What to do

Replace the dependency in your `Cargo.toml`:

```toml
[dependencies]
microclaw = "1"
```

Then update the paths:

| 0.31 | 1.0 |
|---|---|
| `use microclaw_engine::…` | no direct replacement: use the `microclaw` facade (`MicroClaw`, `Tool`, sessions, approvals, checkpoints) |
| custom tools registered inside the engine | `MicroClaw::builder().tool(…)` |

The complete list of renamed and removed items is in the migration section of the SDK
guide: <https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031>
([source](https://github.com/microclaw/microclaw/blob/main/site/docs/embedding-rust.md#migrating-from-microclaw-sdk-031)).

- Crate: <https://crates.io/crates/microclaw>
- API documentation: <https://docs.rs/microclaw>
- Repository: <https://github.com/microclaw/microclaw>
