//! Bounded, order-preserving parallel scheduling primitives shared by Pakt.
//!
//! The crate provides one implementation of the ordered-window state machine
//! and two adapters over it:
//!
//! * [`OrderedWindow`] owns persistent workers and accepts owned jobs; used by
//!   the write-side frame-encode and STORE-seal pipelines.
//! * [`for_each_ordered`] runs a scoped parallel-for over borrowed data; used
//!   by read-side brick decoding and intra-brick frame decoding.
//! * [`effective_slot_cap`] is the single slot-count clamping formula shared by
//!   public options and the device planner.
//!
//! Both adapters consume results and errors strictly in submission order and
//! keep worker panics (`E_FORMAT`) and thread-spawn failures
//! (`E_LOCAL_BUDGET`) deterministic. The crate has no codec, archive, or I/O
//! knowledge and performs no OS probing.

#![forbid(unsafe_code)]

mod limits;
mod ordered;
mod scoped;

pub use limits::effective_slot_cap;
pub use ordered::{OrderedWindow, OrderedWork};
pub use scoped::for_each_ordered;
