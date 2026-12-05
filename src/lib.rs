// SPDX-License-Identifier: MIT

//! Asynchronous access to processed Linux udev events.
//!
//! udev and the kernel use `NETLINK_KOBJECT_UEVENT`, but its two multicast
//! groups have different wire formats:
//!
//! - Group 1, `MONITOR_GROUP_KERNEL`, carries raw kernel uevents as
//!   `ACTION@DEVPATH` followed by NUL-terminated properties.
//! - Group 2, `MONITOR_GROUP_UDEV`, carries events emitted by `udevd` after
//!   rule processing. These use a binary `libudev` header followed by
//!   NUL-terminated properties.
//!
//! `UdevMonitor` joins group 2 and parses both formats permissively. Only
//! `ACTION` and `DEVPATH` are required, so unknown properties and future
//! action strings do not break parsing. The common polling API returns one
//! decoded [`UdevEvent`] at a time:
//!
//! ```no_run
//! #[tokio::main]
//! async fn main() {
//!     let mut mon = nl_udev::UdevMonitor::new();
//!
//!     loop {
//!         match mon.poll().await {
//!             Ok(event) if event.is_events_lost() => {
//!                 eprintln!("the kernel dropped udev events");
//!             }
//!             Ok(event) => {
//!                 println!(
//!                     "{} {}",
//!                     event.action(),
//!                     event.devpath().display()
//!                 );
//!             }
//!             Err(error) if error.is_recoverable() => {
//!                 eprintln!("recoverable udev error: {error}");
//!             }
//!             Err(error) => {
//!                 eprintln!("fatal udev error: {error}");
//!                 break;
//!             }
//!         }
//!     }
//! }
//! ```
//!
//! For stream combinators, `UdevMonitor::events` returns a fallible stream:
//!
//! ```no_run
//! use futures_util::TryStreamExt;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), nl_udev::UdevError> {
//!     let mut mon = nl_udev::UdevMonitor::new();
//!     let mut events = mon.events();
//!
//!     loop {
//!         match events.try_next().await {
//!             Ok(Some(event)) if event.is_events_lost() => {
//!                 eprintln!("the kernel dropped udev events");
//!             }
//!             Ok(Some(event)) => {
//!                 println!(
//!                     "{} {}",
//!                     event.action(),
//!                     event.devpath().display()
//!                 );
//!             }
//!             Ok(None) => break,
//!             Err(error) if error.is_recoverable() => {
//!                 eprintln!("recoverable udev error: {error}");
//!             }
//!             Err(error) => return Err(error),
//!         }
//!     }
//!
//!     Ok(())
//! }
//! ```
//!
//! The monitor's socket is created in the network namespace of the thread
//! that first uses the monitor. Linux broadcasts hardware uevents only in the
//! initial network namespace, so monitors in container private network
//! namespaces do not receive them. Cross-namespace monitoring is not
//! supported.
//!
//! Kernel event loss is reported as a synthetic [`UdevEvent`] for which
//! [`UdevEvent::is_events_lost`] returns true, not as an error.

#![deny(missing_docs)]

mod error;
mod event;
mod monitor;
mod raw_socket;
mod socket;
#[cfg(test)]
mod tests;

const MONITOR_GROUP_UDEV: u32 = 2;

// Compile the examples in the README as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub use self::{
    error::{ErrorKind, UdevError},
    event::{UdevEvent, UdevEventSource},
    monitor::UdevMonitor,
};
