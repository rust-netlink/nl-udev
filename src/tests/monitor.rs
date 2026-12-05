// SPDX-License-Identifier: MIT

use std::{io, path::Path};

use nix::sys::socket::{NetlinkAddr, UnixCredentials};

use crate::{
    ErrorKind, MONITOR_GROUP_UDEV, UdevEvent, UdevEventSource,
    monitor::{decode_datagram, receive_result, trusted_sender_uid},
    raw_socket::{ReceiveError, ReceivedDatagram},
};

const KERNEL_ADD: &[u8] = include_bytes!("fixtures/kernel-add.bin");

fn credentials(uid: u32) -> UnixCredentials {
    UnixCredentials::from(nix::libc::ucred {
        pid: 1,
        uid,
        gid: 0,
    })
}

fn datagram(
    bytes: &[u8],
    group: u32,
    uid: Option<u32>,
) -> ReceivedDatagram<'_> {
    ReceivedDatagram {
        bytes,
        sender: NetlinkAddr::new(0, group),
        credentials: uid.map(credentials),
    }
}

#[test]
fn accepts_trusted_sender() {
    let event =
        decode_datagram(datagram(KERNEL_ADD, MONITOR_GROUP_UDEV, Some(0)))
            .expect("trusted event");

    assert_eq!(event.action(), "add");
    assert_eq!(event.source(), UdevEventSource::Kernel);
}

#[test]
fn rejects_unexpected_group() {
    let error =
        decode_datagram(datagram(KERNEL_ADD, 1, Some(0))).expect_err("group");

    assert_eq!(error.kind(), ErrorKind::UnexpectedGroup);
}

#[test]
fn rejects_missing_credentials() {
    let error = decode_datagram(datagram(KERNEL_ADD, MONITOR_GROUP_UDEV, None))
        .expect_err("credentials");

    assert_eq!(error.kind(), ErrorKind::MissingCredentials);
}

#[test]
fn rejects_untrusted_sender() {
    let error = decode_datagram(datagram(
        KERNEL_ADD,
        MONITOR_GROUP_UDEV,
        Some(u32::MAX),
    ))
    .expect_err("trusted uid");

    assert_eq!(error.kind(), ErrorKind::UnauthorizedSender);
}

#[test]
fn empty_datagram_is_closed() {
    let error = decode_datagram(datagram(&[], MONITOR_GROUP_UDEV, Some(0)))
        .expect_err("closed");

    assert_eq!(error.kind(), ErrorKind::Closed);
}

#[test]
fn trusts_root_real_and_effective_uid() {
    assert!(trusted_sender_uid(0));
    assert!(trusted_sender_uid(nix::unistd::getuid().as_raw()));
    assert!(trusted_sender_uid(nix::unistd::geteuid().as_raw()));
    assert!(!trusted_sender_uid(u32::MAX));
}

#[test]
fn enobufs_becomes_events_lost_event() {
    let event = receive_result(ReceiveError::Io(io::Error::from_raw_os_error(
        nix::libc::ENOBUFS,
    )))
    .expect("synthetic event");

    assert!(event.is_events_lost());
    assert_eq!(event.source(), UdevEventSource::EventsLost);
    assert_eq!(event.action(), UdevEvent::EVENTS_LOST_ACTION);
    assert_eq!(event.devpath(), Path::new("/"));
    assert_eq!(event.seqnum(), None);
    assert_eq!(event.properties_raw().count(), 0);
}

#[test]
fn oversized_datagram_is_a_malformed_datagram_error() {
    let error = receive_result(ReceiveError::TooLarge {
        size: 1024,
        max: 512,
    })
    .expect_err("oversized datagram");

    assert_eq!(error.kind(), ErrorKind::MalformedDatagram);
    assert!(error.msg().contains("1024"));
}
