//! xngin-rs: SDK for building XNAP agents (see SPEC.md v2).
//!
//! An agent accepts multiplexed XNAP connections from nginx workers and
//! returns a [`Verdict`] for each request [`Request`].

pub mod tls;
pub mod proto;
pub mod server;
pub mod decode;
pub mod sink;
mod stream_decode;

pub use proto::*;
pub use server::*;
pub use decode::*;
pub use sink::{BodySink, Flow, NotifyView};

#[cfg(test)]
#[path = "proto_tests.rs"]
mod proto_tests;

#[cfg(test)]
#[path = "conformance_tests.rs"]
mod conformance_tests;

#[cfg(test)]
#[path = "server_tests.rs"]
mod server_tests;

#[cfg(test)]
#[path = "decode_tests.rs"]
mod decode_tests;

#[cfg(test)]
#[path = "sink_tests.rs"]
mod sink_tests;

#[cfg(test)]
#[path = "stream_decode_tests.rs"]
mod stream_decode_tests;
