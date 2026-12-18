//! CDSK-78 opt-in post-quantum envelope v2 fixture and benchmark support.
//!
//! Shared by the `pq_kat` integration test and the `pq_kat_gen` / `pq_bench`
//! examples, all of which require the non-default `pq-kat` feature. Nothing
//! here is part of the `coincube-core` library, its default build or the
//! Mobile FFI (`coincube-keychain-ffi`) dependency graph.
#![allow(dead_code)]

pub mod codec;
pub mod envelope;
pub mod frodo;
pub mod kat;
pub mod mceliece;
pub mod slh_dsa;
