# TODO

No outstanding tasks.

## Investigation Notes

- `nlmon` cannot capture `NETLINK_KOBJECT_UEVENT` traffic on the tested
  kernel. `netlink_filter_tap()` whitelists only route, usersock, sock_diag,
  nflog, xfrm, fib lookup, netfilter, and generic netlink. An `nlmon` capture
  therefore contains no udev packets. The fixtures were captured with a raw
  `NETLINK_KOBJECT_UEVENT` socket bound to groups 1 and 2 with `SO_PASSCRED`.
- Sockets and events exist only in the network namespace of the creating
  thread. No cross-namespace forwarding is implemented.

## Validation

The following checks passed after these changes:

- `cargo test --all-targets`
- `cargo test --doc`
- `cargo +1.88 test --all-targets --ignore-rust-version`
- `cargo +1.88 test --doc --ignore-rust-version`
- `cargo clippy --all-targets -- -D warnings`
- `cargo fmt --all -- --check`
- Real `udevadm trigger` integration test on a systemd udev test VM
