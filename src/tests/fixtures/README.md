# Captured udev netlink datagrams

These fixtures are raw datagrams captured from a real
`NETLINK_KOBJECT_UEVENT` socket on an Arch Linux test VM:

- kernel: `7.3.6-arch1-1`
- systemd/udev: 262
- capture date: 2026-12-05

They were captured while exercising a dummy network interface named
`nludev0`.

## Why not nlmon?

The original plan was to use `tcpdump` on an `nlmon` interface. On this
kernel, `nlmon` does not receive `NETLINK_KOBJECT_UEVENT` traffic.
`netlink_filter_tap()` in `net/netlink/af_netlink.c` whitelists only
`NETLINK_ROUTE`, `NETLINK_USERSOCK`, `NETLINK_SOCK_DIAG`, `NETLINK_NFLOG`,
`NETLINK_XFRM`, `NETLINK_FIB_LOOKUP`, `NETLINK_NETFILTER`, and
`NETLINK_GENERIC`. An `nlmon` capture therefore contains no udev packets.

Instead, the fixtures were recorded by binding a raw
`NETLINK_KOBJECT_UEVENT` socket to groups 1 and 2 with `SO_PASSCRED`, and
writing each `recvmsg()` payload to a file. This records the same datagrams
delivered to kernel and udev monitor sockets.

## Why not udevadm test?

`udevadm test` only simulates rule processing locally. It does not send a
kernel uevent or a processed udev multicast event. `udevadm trigger` writes
the sysfs `uevent` attribute, which produces real group 1 and group 2
datagrams.

## Capture procedure

The interface was created and removed with:

```sh
ip link add nludev0 type dummy
```

Each action was generated with:

```sh
udevadm trigger --action=add     /sys/class/net/nludev0
udevadm trigger --action=change  /sys/class/net/nludev0
udevadm trigger --action=move    /sys/class/net/nludev0
udevadm trigger --action=online  /sys/class/net/nludev0
udevadm trigger --action=offline /sys/class/net/nludev0
udevadm trigger --action=bind    /sys/class/net/nludev0
udevadm trigger --action=unbind  /sys/class/net/nludev0
udevadm trigger --action=remove  /sys/class/net/nludev0
ip link del nludev0
```

The add fixture comes from the actual interface creation. The remove fixture
comes from the actual interface deletion. The other actions were caused by
`udevadm trigger`, so the scenario is synthetic, but the datagrams are real
wire data emitted by the kernel and `systemd-udevd`.

## Files

- `kernel-*.bin`: group 1 kernel-format datagrams, starting with
  `ACTION@DEVPATH`.
- `udev-*.bin`: group 2 processed datagrams, starting with the `libudev`
  envelope.

The action set covers every value in systemd's device action table:
`add`, `change`, `move`, `online`, `offline`, `bind`, `unbind`, and `remove`.
