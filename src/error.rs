// SPDX-License-Identifier: MIT

use std::fmt;

use thiserror::Error;

/// A broad category of [`UdevError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Creating or configuring the netlink socket failed.
    Socket,
    /// Receiving a datagram failed.
    Receive,
    /// A datagram was malformed at the socket layer.
    MalformedDatagram,
    /// A datagram payload could not be parsed as a udev event.
    Parse,
    /// A datagram arrived through an unexpected multicast group.
    UnexpectedGroup,
    /// A datagram did not contain sender credentials.
    MissingCredentials,
    /// A datagram came from an untrusted sender UID.
    UnauthorizedSender,
    /// The underlying monitor is closed.
    Closed,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Socket => "socket",
                Self::Receive => "receive",
                Self::MalformedDatagram => "malformed_datagram",
                Self::Parse => "parse",
                Self::UnexpectedGroup => "unexpected_group",
                Self::MissingCredentials => "missing_credentials",
                Self::UnauthorizedSender => "unauthorized_sender",
                Self::Closed => "closed",
            }
        )
    }
}

/// An error returned by public fallible `nl-udev` APIs.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UdevError {
    kind: ErrorKind,
    msg: String,
}

impl UdevError {
    /// Create a new error.
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }

    /// Return the error category.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the error message.
    pub fn msg(&self) -> &str {
        &self.msg
    }

    /// Whether polling again may produce a useful event.
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::MalformedDatagram
                | ErrorKind::Parse
                | ErrorKind::UnexpectedGroup
                | ErrorKind::MissingCredentials
                | ErrorKind::UnauthorizedSender
        )
    }

    pub(crate) fn socket(error: impl fmt::Display) -> Self {
        Self::new(
            ErrorKind::Socket,
            format!("failed to initialize the udev netlink socket: {error}"),
        )
    }

    pub(crate) fn receive(error: impl fmt::Display) -> Self {
        Self::new(
            ErrorKind::Receive,
            format!("failed to receive a udev netlink datagram: {error}"),
        )
    }

    pub(crate) fn malformed_datagram(reason: impl fmt::Display) -> Self {
        Self::new(
            ErrorKind::MalformedDatagram,
            format!("malformed udev netlink datagram: {reason}"),
        )
    }

    pub(crate) fn socket_query(error: impl fmt::Display) -> Self {
        Self::new(
            ErrorKind::Socket,
            format!("failed to query the udev netlink socket: {error}"),
        )
    }

    pub(crate) fn unexpected_group(actual: u32) -> Self {
        Self::new(
            ErrorKind::UnexpectedGroup,
            format!("received an event from unexpected netlink group {actual}"),
        )
    }

    pub(crate) fn missing_credentials() -> Self {
        Self::new(
            ErrorKind::MissingCredentials,
            "received a udev event without sender credentials",
        )
    }

    pub(crate) fn unauthorized_sender(uid: u32) -> Self {
        Self::new(
            ErrorKind::UnauthorizedSender,
            format!("rejected a udev event sent by uid {uid}"),
        )
    }

    pub(crate) fn closed() -> Self {
        Self::new(ErrorKind::Closed, "the udev monitor is closed")
    }

    pub(crate) fn parse(error: UdevParseError) -> Self {
        Self::new(ErrorKind::Parse, format!("invalid udev event: {error}"))
    }
}

impl fmt::Display for UdevError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for UdevError {}

/// A malformed uevent datagram.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub(crate) enum UdevParseError {
    /// The datagram ended before all mandatory `libudev` header fields.
    #[error(
        "udev header is truncated: got {actual} bytes, need at least {minimum}"
    )]
    TruncatedHeader {
        /// Number of bytes in the datagram.
        actual: usize,
        /// Number of bytes required for the mandatory header fields.
        minimum: usize,
    },

    /// The userspace uevent header does not begin with `libudev\0`.
    #[error("invalid udev header prefix")]
    InvalidPrefix,

    /// The userspace uevent header has an unexpected magic value.
    #[error("invalid udev magic {actual:#010x}, expected 0xfeedcafe")]
    InvalidMagic {
        /// Magic value read from the datagram.
        actual: u32,
    },

    /// The userspace header size or properties offset is invalid.
    #[error(
        "invalid udev header layout: header_size={header_size}, \
         properties_offset={properties_offset}, datagram_len={datagram_len}"
    )]
    InvalidHeaderLayout {
        /// Header size advertised by the sender.
        header_size: u32,
        /// Offset of the properties buffer.
        properties_offset: u32,
        /// Total datagram length.
        datagram_len: usize,
    },

    /// The properties buffer extends beyond the datagram or does not consume
    /// all of it.
    #[error(
        "invalid udev properties range: offset={offset}, length={length}, \
         datagram_len={datagram_len}"
    )]
    InvalidPropertiesRange {
        /// Offset of the properties buffer.
        offset: u32,
        /// Advertised properties length.
        length: u32,
        /// Total datagram length.
        datagram_len: usize,
    },

    /// A NUL-terminated record ends at the end of the datagram.
    #[error("missing NUL terminator for udev record at offset {offset}")]
    MissingNulTerminator {
        /// Offset of the unterminated record.
        offset: usize,
    },

    /// A properties record does not contain `KEY=VALUE`.
    #[error("malformed udev property at offset {offset}: expected KEY=VALUE")]
    MalformedProperty {
        /// Offset of the malformed property.
        offset: usize,
    },

    /// The kernel-style `ACTION@DEVPATH` header is malformed.
    #[error("invalid kernel uevent header")]
    InvalidKernelHeader,

    /// The event does not contain a required property.
    #[error("udev event is missing required property {name}")]
    MissingProperty {
        /// Required property name.
        name: &'static str,
    },

    /// A required property is not valid UTF-8.
    #[error("udev property {name} is not valid UTF-8")]
    InvalidPropertyEncoding {
        /// Property name.
        name: &'static str,
    },

    /// A kernel header disagrees with the corresponding property record.
    #[error("kernel uevent header conflicts with property {name}")]
    ConflictingProperty {
        /// Conflicting property name.
        name: &'static str,
    },

    /// The event action is empty.
    #[error("udev event has an empty action")]
    EmptyAction,

    /// The event device path is empty or is not absolute.
    #[error("udev event has an invalid DEVPATH")]
    InvalidDevpath,
}
