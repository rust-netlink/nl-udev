// SPDX-License-Identifier: MIT

use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
    bind, getsockname, sendto, setsockopt, socket, sockopt,
};

use crate::raw_socket::{RawSocket, ReceiveError};

fn usersock_receiver(max_datagram_size: usize) -> RawSocket {
    RawSocket::new_with(
        SockProtocol::NetlinkUserSock,
        0,
        1024 * 1024,
        max_datagram_size,
    )
    .expect("create usersock receiver")
}

fn usersock_sender() -> OwnedFd {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkUserSock,
    )
    .expect("create usersock sender");
    let _ = setsockopt(&fd, sockopt::SndBuf, &(1024 * 1024));
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))
        .expect("bind usersock sender");
    fd
}

fn send_datagram(receiver: &RawSocket, payload: &[u8]) {
    let receiver_addr =
        getsockname::<NetlinkAddr>(receiver.as_raw_fd()).expect("getsockname");
    let sender = usersock_sender();

    sendto(
        sender.as_raw_fd(),
        payload,
        &NetlinkAddr::new(receiver_addr.pid(), 0),
        MsgFlags::empty(),
    )
    .expect("send usersock datagram");
}

#[test]
fn receives_datagram_larger_than_64_kib() {
    let payload = vec![0x5a_u8; 96 * 1024];
    let mut receiver = usersock_receiver(1024 * 1024);
    send_datagram(&receiver, &payload);

    let datagram = receiver.recv().expect("receive large datagram");

    assert_eq!(datagram.bytes, payload);
    assert!(datagram.credentials.is_some());
}

#[test]
fn rejects_datagram_above_configured_limit() {
    let payload = vec![0x23_u8; 32 * 1024];
    let mut receiver = usersock_receiver(16 * 1024);
    send_datagram(&receiver, &payload);

    match receiver.recv() {
        Err(ReceiveError::TooLarge { size, max }) => {
            assert_eq!(size, payload.len());
            assert_eq!(max, 16 * 1024);
        }
        Err(other) => panic!("unexpected receive error: {other:?}"),
        Ok(_) => panic!("unexpected successful receive"),
    }

    // The oversized datagram must have been discarded, so the next datagram
    // is still readable.
    let next_payload = b"next";
    send_datagram(&receiver, next_payload);
    let datagram = receiver.recv().expect("receive datagram after overflow");
    assert_eq!(datagram.bytes, next_payload);
}

#[test]
fn reports_effective_receive_buffer_size() {
    let receiver = usersock_receiver(1024 * 1024);

    let size = receiver
        .receive_buffer_size()
        .expect("query receive buffer size");

    assert!(size > 0);
}
