//! # `microclaw-sdk` is deprecated: use [`microclaw`](https://crates.io/crates/microclaw)
//!
//! `microclaw-sdk` was the MicroClaw Rust SDK facade up to 0.31. MicroClaw 1.0 publishes one
//! library crate,
//! `microclaw`. The SDK is now the `microclaw` crate itself.
//!
//! This release contains no code. Replace the dependency in your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! microclaw = "1"
//! ```
//!
//! Every renamed and removed item is listed in the migration section of the SDK guide:
//! <https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031>.
//!
//! API documentation of the replacement: <https://docs.rs/microclaw>.
#![deprecated(
    since = "0.32.0",
    note = "`microclaw-sdk` is deprecated: depend on `microclaw = \"1\"` instead; see https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031"
)]
#![no_std]
