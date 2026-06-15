//! SignalScreen signing-hygiene checker engine.
//!
//! Modules are added task-by-task as the pipeline is built:
//! pe -> signature -> cert -> checks -> score -> report, with `analyze()` wiring them.

pub mod cert;
pub mod pe;
pub mod signature;
