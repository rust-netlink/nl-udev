// SPDX-License-Identifier: MIT

use std::task::{Context, Poll};

use futures_core::{Stream, TryStream};
use futures_util::future::poll_fn;

use crate::{
    ErrorKind, MONITOR_GROUP_UDEV, UdevError, UdevEvent,
    raw_socket::{ReceiveError, ReceivedDatagram},
    socket::NetlinkSocket,
};

/// The receive queue size requested by [`UdevMonitor::new`].
const DEFAULT_RECEIVE_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// An asynchronous monitor for processed udev events.
///
/// The socket is created lazily the first time the monitor is used, so
/// [`UdevMonitor::new`] does not need to run inside an async runtime
/// initializer. The socket belongs to the network namespace of the thread
/// that creates it.
///
/// # Network namespaces
///
/// The monitor observes only events delivered in the network namespace of the
/// thread that creates its socket. Linux broadcasts hardware uevents only in
/// the initial network namespace, so a monitor created in a container's
/// private network namespace will not receive them and will wait indefinitely.
/// Cross-namespace monitoring is not supported.
///
/// # Exclusive polling
///
/// Polling and stream creation require `&mut self`, which prevents multiple
/// consumers from waiting on the same socket and starving each other.
pub struct UdevMonitor {
    socket: Option<NetlinkSocket>,
    requested_receive_buffer_size: usize,
}

impl Default for UdevMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl UdevMonitor {
    /// Create a monitor for processed udev events on multicast group 2.
    ///
    /// Socket creation and binding errors are reported when the future from
    /// [`poll`](Self::poll), the stream from [`events`](Self::events), or
    /// [`effective_receive_buffer_size`](Self::effective_receive_buffer_size)
    /// first uses the socket. The monitor requests a 4 MiB socket receive
    /// queue; use [`with_receive_buffer_size`](Self::with_receive_buffer_size)
    /// to request a different size.
    pub fn new() -> Self {
        Self::with_receive_buffer_size(DEFAULT_RECEIVE_BUFFER_SIZE)
    }

    /// Create a monitor with a specific requested `SO_RCVBUF` size.
    ///
    /// The kernel may clamp the value or double it for accounting overhead.
    /// Use [`effective_receive_buffer_size`](Self::effective_receive_buffer_size)
    /// to inspect the value actually installed on the socket. A value of zero
    /// leaves the kernel default unchanged.
    pub fn with_receive_buffer_size(
        requested_receive_buffer_size: usize,
    ) -> Self {
        Self {
            socket: None,
            requested_receive_buffer_size,
        }
    }

    /// Receive the next udev event.
    ///
    /// This method returns one item from the same fallible event source
    /// exposed by [`events`](Self::events). The monitor is single-consumer:
    /// the mutable borrow prevents two tasks from polling one socket and
    /// leaving one of them asleep.
    ///
    /// Kernel event loss is reported as an [`UdevEvent`] for which
    /// [`UdevEvent::is_events_lost`] returns true, not as an error.
    pub async fn poll(&mut self) -> Result<UdevEvent, UdevError> {
        poll_fn(|cx| self.poll_event(cx)).await
    }

    /// Return a fallible stream of processed udev events.
    ///
    /// The returned value implements [`TryStream`] and can be consumed with
    /// `futures_util::TryStreamExt::try_next`. The mutable borrow ensures that
    /// only one consumer can poll the underlying socket at a time.
    pub fn events(
        &mut self,
    ) -> impl TryStream<Ok = UdevEvent, Error = UdevError> + Send + '_ {
        UdevEventStream {
            monitor: self,
            finished: false,
        }
    }

    /// Return the effective `SO_RCVBUF` size of the monitor socket.
    ///
    /// The socket is created on demand, in the network namespace of the
    /// calling thread, so this method must be called from a Tokio runtime. It
    /// can be used to create the socket before an external event source is
    /// triggered. Linux may clamp the requested value or report it doubled to
    /// account for kernel bookkeeping overhead.
    pub fn effective_receive_buffer_size(
        &mut self,
    ) -> Result<usize, UdevError> {
        self.socket()?
            .receive_buffer_size()
            .map_err(UdevError::socket_query)
    }

    fn poll_event(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<UdevEvent, UdevError>> {
        let socket = match self.socket() {
            Ok(socket) => socket,
            Err(error) => return Poll::Ready(Err(error)),
        };

        match socket.poll_recv(cx, decode_datagram) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(result)) => Poll::Ready(result),
            Poll::Ready(Err(error)) => Poll::Ready(receive_result(error)),
        }
    }

    fn socket(&mut self) -> Result<&mut NetlinkSocket, UdevError> {
        if self.socket.is_none() {
            let socket = NetlinkSocket::new(self.requested_receive_buffer_size)
                .map_err(UdevError::socket)?;
            self.socket = Some(socket);
        }

        self.socket.as_mut().ok_or_else(|| {
            UdevError::socket(std::io::Error::other(
                "failed to install the initialized udev netlink socket",
            ))
        })
    }
}

struct UdevEventStream<'a> {
    monitor: &'a mut UdevMonitor,
    finished: bool,
}

impl Stream for UdevEventStream<'_> {
    type Item = Result<UdevEvent, UdevError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }

        match self.monitor.poll_event(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(event)) => Poll::Ready(Some(Ok(event))),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::Closed => {
                self.finished = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(error)) => {
                if !error.is_recoverable() {
                    self.finished = true;
                }
                Poll::Ready(Some(Err(error)))
            }
        }
    }
}

pub(crate) fn decode_datagram(
    datagram: ReceivedDatagram<'_>,
) -> Result<UdevEvent, UdevError> {
    let group = datagram.sender.groups();
    if group != MONITOR_GROUP_UDEV {
        return Err(UdevError::unexpected_group(group));
    }

    let credentials = datagram
        .credentials
        .ok_or_else(UdevError::missing_credentials)?;
    let uid = credentials.uid();
    if !trusted_sender_uid(uid) {
        return Err(UdevError::unauthorized_sender(uid));
    }

    if datagram.bytes.is_empty() {
        return Err(UdevError::closed());
    }

    UdevEvent::from_bytes(datagram.bytes)
}

pub(crate) fn trusted_sender_uid(uid: u32) -> bool {
    uid == 0
        || uid == nix::unistd::getuid().as_raw()
        || uid == nix::unistd::geteuid().as_raw()
}

/// Convert a receive error into either a synthetic loss event or an error.
pub(crate) fn receive_result(
    error: ReceiveError,
) -> Result<UdevEvent, UdevError> {
    match error {
        ReceiveError::Io(error)
            if error.raw_os_error() == Some(nix::libc::ENOBUFS) =>
        {
            Ok(UdevEvent::events_lost())
        }
        ReceiveError::Io(error) => Err(UdevError::receive(error)),
        ReceiveError::Malformed(reason) => {
            Err(UdevError::malformed_datagram(reason))
        }
        ReceiveError::TooLarge { size, max } => {
            Err(UdevError::malformed_datagram(format!(
                "oversized netlink datagram: {size} bytes (limit {max})"
            )))
        }
    }
}
