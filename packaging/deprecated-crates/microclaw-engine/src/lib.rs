//! # `microclaw-engine` is deprecated: use [`microclaw`](https://crates.io/crates/microclaw)
//!
//! `microclaw-engine` was the MicroClaw Agent Engine up to 0.31. MicroClaw 1.0 publishes one
//! library crate,
//! `microclaw`. The Agent Engine is now an internal module of the `microclaw` crate. It has no
//! public module tree of its own any more: build and drive it through
//! `microclaw::MicroClaw::builder()`, which the default `standard` feature provides.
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
    note = "`microclaw-engine` is deprecated: depend on `microclaw = \"1\"` instead; see https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031"
)]
#![no_std]
