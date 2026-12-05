// SPDX-License-Identifier: MIT

use std::{
    io,
    task::{Context, Poll, ready},
};

use tokio::io::{Interest, unix::AsyncFd};

use crate::raw_socket::{RawSocket, ReceiveError, ReceivedDatagram};

pub(crate) struct NetlinkSocket(AsyncFd<RawSocket>);

impl NetlinkSocket {
    pub(crate) fn new(receive_buffer_size: usize) -> io::Result<Self> {
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let socket = RawSocket::new(receive_buffer_size)?;
        // SAFETY: `RawSocket` owns a valid open descriptor and never replaces
        // that descriptor while it is owned by the `AsyncFd`.
        let socket = unsafe {
            AsyncFd::register_with_interest(socket, Interest::READABLE)
        }
        .map_err(io::Error::from)?;
        Ok(Self(socket))
    }

    pub(crate) fn receive_buffer_size(&self) -> io::Result<usize> {
        self.0.get_ref().receive_buffer_size()
    }

    /// Poll for one datagram and decode it while the receive buffer is
    /// borrowed.
    ///
    /// Decoding inside the readiness guard keeps the receive buffer reusable
    /// without exposing its borrow outside this call.
    pub(crate) fn poll_recv<T>(
        &mut self,
        cx: &mut Context<'_>,
        mut decode: impl FnMut(ReceivedDatagram<'_>) -> T,
    ) -> Poll<Result<T, ReceiveError>> {
        loop {
            let mut ready = ready!(self.0.poll_read_ready_mut(cx))?;

            match ready.try_io(|inner| match inner.get_mut().recv() {
                Ok(datagram) => Ok(Ok(decode(datagram))),
                Err(ReceiveError::Io(error))
                    if error.kind() == io::ErrorKind::WouldBlock =>
                {
                    Err(error)
                }
                Err(error) => Ok(Err(error)),
            }) {
                Ok(Ok(result)) => return Poll::Ready(result),
                Ok(Err(error)) => {
                    return Poll::Ready(Err(ReceiveError::Io(error)));
                }
                Err(_would_block) => continue,
            }
        }
    }
}
