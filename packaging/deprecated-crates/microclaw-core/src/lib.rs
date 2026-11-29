//! # `microclaw-core` is deprecated: use [`microclaw`](https://crates.io/crates/microclaw)
//!
//! `microclaw-core` was the MicroClaw run protocol and shared types up to 0.31. MicroClaw 1.0
//! publishes one library crate,
//! `microclaw`. The protocol types are the `minimal` feature of the `microclaw` crate: no async
//! runtime and no Agent Engine in the dependency tree.
//!
//! This release contains no code. Replace the dependency in your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! microclaw = { version = "1", default-features = false, features = ["minimal"] }
//! ```
//!
//! Every renamed and removed item is listed in the migration section of the SDK guide:
//! <https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031>.
//!
//! API documentation of the replacement: <https://docs.rs/microclaw>.
#![deprecated(
    since = "0.32.0",
    note = "`microclaw-core` is deprecated: depend on `microclaw = { version = \"1\", default-features = false, features = [\"minimal\"] }` instead; see https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031"
)]
#![no_std]
