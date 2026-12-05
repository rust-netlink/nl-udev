# nl-udev

`nl-udev` is an asynchronous Rust client for Linux processed udev events.
It joins the `MONITOR_GROUP_UDEV` multicast group on
`NETLINK_KOBJECT_UEVENT`, parses the `libudev` wire format, validates the
sender, and exposes events through a fallible stream.

This crate listens to group 2, the events emitted by `systemd-udevd` after
device rules have been processed. It does not use the kernel-only group 1.

## Poll one event at a time

```rust,no_run
#[tokio::main]
async fn main() {
    let mut mon = nl_udev::UdevMonitor::new();

    loop {
        match mon.poll().await {
            Ok(event) if event.is_events_lost() => {
                eprintln!("the kernel dropped udev events");
            }
            Ok(event) => {
                println!("{} {}", event.action(), event.devpath().display());

                if let Some(subsystem) = event.subsystem() {
                    println!("subsystem: {subsystem}");
                }
            }
            Err(error) if error.is_recoverable() => {
                eprintln!("recoverable udev error: {error}");
            }
            Err(error) => {
                eprintln!("fatal udev error: {error}");
                break;
            }
        }
    }
}
```

`poll` and `events` require `&mut self`. A monitor is intentionally
single-consumer: sharing one socket between independent pollers can leave one
task asleep while datagrams are queued.

## Use the `TryStream` API

```rust,no_run
use futures_util::TryStreamExt;

#[tokio::main]
async fn main() -> Result<(), nl_udev::UdevError> {
    let mut mon = nl_udev::UdevMonitor::new();
    let mut events = mon.events();

    loop {
        match events.try_next().await {
            Ok(Some(event)) if event.is_events_lost() => {
                eprintln!("the kernel dropped udev events");
            }
            Ok(Some(event)) => {
                println!("{} {:?}", event.action(), event.devpath());
            }
            Ok(None) => break,
            Err(error) if error.is_recoverable() => {
                eprintln!("recoverable udev error: {error}");
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}
```

`UdevEvent::property()` exposes UTF-8 values. Use
`UdevEvent::property_raw()` for lossless access to a value that may not be
valid UTF-8. Similarly, `UdevEvent::properties()` iterates over UTF-8
properties, while `UdevEvent::properties_raw()` includes every property.

## Receive queue

`UdevMonitor::new()` requests a 4 MiB `SO_RCVBUF`. Use
`UdevMonitor::with_receive_buffer_size()` to request a larger queue, and
`UdevMonitor::effective_receive_buffer_size()` to inspect the value actually
installed by the kernel. Linux may clamp the requested value and may report it
doubled for kernel bookkeeping overhead.

Event loss is still possible when the queue overflows. It is reported as a
normal `UdevEvent` for which `UdevEvent::is_events_lost()` returns true. Its
action is `UdevEvent::EVENTS_LOST_ACTION` (`events-lost`), its device path is
`/`, and it has no properties. Event loss is not an error.

## Parsing

Parsing is deliberately permissive and forward compatible. Only `ACTION` and
`DEVPATH` are required. Unknown action strings and unknown properties are
preserved, and `SUBSYSTEM` or a valid `SEQNUM` are not required. This avoids
coupling the crate to every libudev validation change. `SEQNUM` is parsed on
demand; a missing, nonnumeric, or zero value yields `None` from `seqnum()`.

## Namespace and sender policy

The monitor socket is created in the network namespace of the thread that
first uses the monitor. Only events delivered in that namespace are visible.
Linux broadcasts hardware uevents only in the initial network namespace, so a
monitor created in a container's private network namespace will not receive
them and will wait indefinitely. Cross-namespace monitoring is not supported.

The socket enables `SO_PASSCRED` and rejects events unless the sender UID is
root, the current real UID, or the current effective UID. In normal operation,
`systemd-udevd` sends these events as root. User-namespace-forwarded events are
not supported yet; the current release applies the UID check uniformly.

Linux and a Tokio runtime are required.

License: MIT
