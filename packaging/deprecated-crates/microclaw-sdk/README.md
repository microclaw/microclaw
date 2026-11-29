# microclaw-sdk is deprecated: use `microclaw`

`microclaw-sdk` was the MicroClaw Rust SDK facade up to 0.31. MicroClaw 1.0 publishes **one** library crate,
[`microclaw`](https://crates.io/crates/microclaw). The SDK is now the `microclaw` crate itself.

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
| `use microclaw_sdk::X` | `use microclaw::X` |
| feature `standard` with your own `RunExecutor` | `microclaw = { version = "1", default-features = false, features = ["runtime"] }` |
| feature `remote-worker` | `features = ["runtime", "remote-worker"]`, or `full` |
| feature `full` | `microclaw = { version = "1", features = ["full"] }` |

The complete list of renamed and removed items is in the migration section of the SDK
guide: <https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031>
([source](https://github.com/microclaw/microclaw/blob/main/site/docs/embedding-rust.md#migrating-from-microclaw-sdk-031)).

- Crate: <https://crates.io/crates/microclaw>
- API documentation: <https://docs.rs/microclaw>
- Repository: <https://github.com/microclaw/microclaw>
