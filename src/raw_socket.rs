// SPDX-License-Identifier: MIT

use std::{
    io::{self, IoSliceMut},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
};

use nix::{
    cmsg_space,
    errno::Errno,
    sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, NetlinkAddr, SockFlag,
        SockProtocol, SockType, UnixCredentials, bind, getsockopt, recvmsg,
        setsockopt, sockopt,
    },
};

use crate::MONITOR_GROUP_UDEV;

/// Upper bound for a single datagram.
///
/// Netlink datagram length is ultimately bounded by the sender's socket send
/// buffer, but an explicit cap keeps a misbehaving trusted sender from
/// triggering an unbounded allocation.
const MAX_DATAGRAM_SIZE: usize = 16 * 1024 * 1024;

pub(crate) struct ReceivedDatagram<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) sender: NetlinkAddr,
    pub(crate) credentials: Option<UnixCredentials>,
}

#[derive(Debug)]
pub(crate) enum ReceiveError {
    Io(io::Error),
    Malformed(&'static str),
    TooLarge { size: usize, max: usize },
}

impl From<io::Error> for ReceiveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) struct RawSocket {
    fd: OwnedFd,
    buffer: Vec<u8>,
    max_datagram_size: usize,
}

impl RawSocket {
    pub(crate) fn new(receive_buffer_size: usize) -> io::Result<Self> {
        Self::new_with(
            SockProtocol::NetlinkKObjectUEvent,
            MONITOR_GROUP_UDEV,
            receive_buffer_size,
            MAX_DATAGRAM_SIZE,
        )
    }

    pub(crate) fn new_with(
        protocol: SockProtocol,
        groups: u32,
        receive_buffer_size: usize,
        max_datagram_size: usize,
    ) -> io::Result<Self> {
        let fd = nix::sys::socket::socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            protocol,
        )
        .map_err(errno_to_io)?;

        setsockopt(&fd, sockopt::PassCred, &true).map_err(errno_to_io)?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))
            .map_err(errno_to_io)?;

        // A larger receive queue reduces event loss under bursty device
        // activity. Linux may clamp this value, and inability to raise it is
        // not a reason to reject an otherwise usable monitor. Callers can
        // inspect the effective value with `receive_buffer_size`.
        if receive_buffer_size > 0 {
            let _ = setsockopt(&fd, sockopt::RcvBuf, &receive_buffer_size);
        }

        Ok(Self {
            fd,
            buffer: Vec::new(),
            max_datagram_size,
        })
    }

    /// Return the effective `SO_RCVBUF` value installed by the kernel.
    pub(crate) fn receive_buffer_size(&self) -> io::Result<usize> {
        getsockopt(&self.fd, sockopt::RcvBuf).map_err(errno_to_io)
    }

    /// Receive one datagram into the reusable buffer.
    ///
    /// The returned datagram borrows the buffer and must be consumed before
    /// the next call.
    pub(crate) fn recv(
        &mut self,
    ) -> Result<ReceivedDatagram<'_>, ReceiveError> {
        self.recv_once()
    }

    fn recv_once(&mut self) -> Result<ReceivedDatagram<'_>, ReceiveError> {
        let datagram_len = retry_eintr(|| self.peek_len())?;
        if datagram_len > self.max_datagram_size {
            // Consume and discard the oversized datagram, otherwise it stays
            // at the head of the queue and every later poll reports the same
            // error.
            retry_eintr(|| self.discard_datagram())?;
            return Err(ReceiveError::TooLarge {
                size: datagram_len,
                max: self.max_datagram_size,
            });
        }

        // Keep the allocation and reuse it for later datagrams. Truncating
        // `len` is unnecessary because only the first `datagram_len` bytes are
        // exposed to `recvmsg`.
        if self.buffer.len() < datagram_len {
            self.buffer.resize(datagram_len, 0);
        }

        let (truncated, received_length, sender, credentials) =
            retry_eintr(|| {
                let mut control = cmsg_space!(nix::libc::ucred);
                let mut iov =
                    [IoSliceMut::new(&mut self.buffer[..datagram_len])];

                let message = recvmsg::<NetlinkAddr>(
                    self.fd.as_raw_fd(),
                    &mut iov,
                    Some(&mut control),
                    MsgFlags::MSG_CMSG_CLOEXEC,
                )
                .map_err(errno_to_io)
                .map_err(ReceiveError::Io)?;

                let truncated = message
                    .flags
                    .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
                let received_length = message.bytes;
                let sender = message.address;
                let credentials = message
                    .cmsgs()
                    .map_err(|_| {
                        ReceiveError::Malformed("invalid netlink control data")
                    })?
                    .find_map(|control| match control {
                        ControlMessageOwned::ScmCredentials(credentials) => {
                            Some(credentials)
                        }
                        _ => None,
                    });

                Ok((truncated, received_length, sender, credentials))
            })?;

        if truncated {
            return Err(ReceiveError::Malformed("truncated netlink datagram"));
        }

        let sender = sender
            .ok_or(ReceiveError::Malformed("missing sender netlink address"))?;

        if received_length > datagram_len {
            return Err(ReceiveError::Malformed(
                "netlink datagram length changed during receive",
            ));
        }

        Ok(ReceivedDatagram {
            bytes: &self.buffer[..received_length],
            sender,
            credentials,
        })
    }

    /// Consume and discard the next queued datagram.
    fn discard_datagram(&self) -> Result<(), ReceiveError> {
        let mut byte = [0_u8; 1];
        let mut iov = [IoSliceMut::new(&mut byte)];

        recvmsg::<NetlinkAddr>(
            self.fd.as_raw_fd(),
            &mut iov,
            None,
            MsgFlags::MSG_TRUNC,
        )
        .map_err(errno_to_io)
        .map_err(ReceiveError::Io)?;

        Ok(())
    }

    /// Return the full size of the next queued datagram without consuming it.
    fn peek_len(&self) -> Result<usize, ReceiveError> {
        let mut byte = [0_u8; 1];
        let mut iov = [IoSliceMut::new(&mut byte)];

        let message = recvmsg::<NetlinkAddr>(
            self.fd.as_raw_fd(),
            &mut iov,
            None,
            MsgFlags::MSG_PEEK | MsgFlags::MSG_TRUNC,
        )
        .map_err(errno_to_io)
        .map_err(ReceiveError::Io)?;

        Ok(message.bytes)
    }
}

impl AsFd for RawSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for RawSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

fn errno_to_io(error: Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

fn retry_eintr<T>(
    mut operation: impl FnMut() -> Result<T, ReceiveError>,
) -> Result<T, ReceiveError> {
    loop {
        match operation() {
            Err(ReceiveError::Io(error))
                if error.raw_os_error() == Some(nix::libc::EINTR) => {}
            result => return result,
        }
    }
}
