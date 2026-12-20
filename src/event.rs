// SPDX-License-Identifier: MIT

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use crate::{UdevError, error::UdevParseError};

const LIBUDEV_PREFIX: &[u8; 8] = b"libudev\0";
const LIBUDEV_MAGIC: u32 = 0xfeed_cafe;
const MANDATORY_HEADER_LEN: usize = 24;
const PROPERTIES_OFFSET_OFFSET: usize = 16;
const PROPERTIES_LENGTH_OFFSET: usize = 20;

/// The origin of an entry returned by a monitor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UdevEventSource {
    /// An event emitted by `udevd` after processing device rules.
    Udev,

    /// A raw event emitted directly by the kernel.
    Kernel,

    /// A synthetic notification that the kernel dropped one or more events.
    ///
    /// This is emitted when the netlink socket reports `ENOBUFS`. The event
    /// has no device properties.
    EventsLost,
}

/// A decoded Linux udev event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdevEvent {
    action: String,
    devpath: PathBuf,
    properties: BTreeMap<OsString, OsString>,
    source: UdevEventSource,
}

impl UdevEvent {
    /// The action value used by synthetic event-loss notifications.
    pub const EVENTS_LOST_ACTION: &'static str = "events-lost";

    /// Decode a `NETLINK_KOBJECT_UEVENT` datagram.
    ///
    /// Both the processed udev format and the kernel-style
    /// `ACTION@DEVPATH` format are accepted.
    ///
    /// Parsing is intentionally permissive and forward compatible. Only
    /// `ACTION` and `DEVPATH` are required. Unknown actions and properties are
    /// preserved, and `SUBSYSTEM` or a valid `SEQNUM` are not required.
    pub fn from_bytes(datagram: &[u8]) -> Result<Self, UdevError> {
        Self::from_bytes_inner(datagram).map_err(UdevError::parse)
    }

    pub(crate) fn from_bytes_inner(
        datagram: &[u8],
    ) -> Result<Self, UdevParseError> {
        if datagram.starts_with(b"libudev") {
            decode_libudev(datagram)
        } else {
            decode_kernel(datagram)
        }
    }

    /// The event action, such as `add`, `remove`, or `change`.
    ///
    /// Any nonempty action accepted by the parser is returned unchanged. Use
    /// [`Self::is_events_lost`] to distinguish synthetic loss notifications.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// The sysfs device path, for example
    /// `/devices/virtual/block/loop0`.
    pub fn devpath(&self) -> &Path {
        &self.devpath
    }

    /// All UTF-8 properties in the event.
    ///
    /// Properties whose name or value is not valid UTF-8 are omitted. Use
    /// [`Self::properties_raw`] for lossless iteration.
    pub fn properties(&self) -> impl Iterator<Item = (&str, &str)> {
        self.properties
            .iter()
            .filter_map(|(name, value)| Some((name.to_str()?, value.to_str()?)))
    }

    /// All properties in the event without UTF-8 conversion.
    pub fn properties_raw(
        &self,
    ) -> impl ExactSizeIterator<Item = (&OsStr, &OsStr)> {
        self.properties
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
    }

    /// Look up one event property as UTF-8.
    ///
    /// Returns `None` if the property is absent or its value is not valid
    /// UTF-8. Use [`Self::property_raw`] for lossless access.
    pub fn property(&self, name: &str) -> Option<&str> {
        self.property_raw(OsStr::new(name))?.to_str()
    }

    /// Look up one event property without UTF-8 conversion.
    pub fn property_raw(&self, name: &OsStr) -> Option<&OsStr> {
        self.properties.get(name).map(OsString::as_os_str)
    }

    /// The `SUBSYSTEM` property, if present.
    pub fn subsystem(&self) -> Option<&str> {
        self.property("SUBSYSTEM")
    }

    /// The `DEVTYPE` property, if present.
    pub fn devtype(&self) -> Option<&str> {
        self.property("DEVTYPE")
    }

    /// The `DEVNAME` property, if present.
    pub fn devname(&self) -> Option<&str> {
        self.property("DEVNAME")
    }

    /// The numeric `SEQNUM` property, if present and valid.
    ///
    /// A missing, nonnumeric, or zero value yields `None`.
    pub fn seqnum(&self) -> Option<u64> {
        self.property("SEQNUM")?
            .parse()
            .ok()
            .filter(|&seqnum| seqnum != 0)
    }

    /// The origin of this monitor entry.
    pub fn source(&self) -> UdevEventSource {
        self.source
    }

    /// Whether this is a synthetic notification that events were lost.
    ///
    /// For such an event, [`Self::action`] returns
    /// [`Self::EVENTS_LOST_ACTION`], [`Self::devpath`] returns `/`, and there
    /// are no properties.
    pub fn is_events_lost(&self) -> bool {
        self.source == UdevEventSource::EventsLost
    }

    pub(crate) fn events_lost() -> Self {
        Self {
            action: Self::EVENTS_LOST_ACTION.to_owned(),
            devpath: PathBuf::from("/"),
            properties: BTreeMap::new(),
            source: UdevEventSource::EventsLost,
        }
    }
}

fn decode_libudev(datagram: &[u8]) -> Result<UdevEvent, UdevParseError> {
    if datagram.len() < MANDATORY_HEADER_LEN {
        return Err(UdevParseError::TruncatedHeader {
            actual: datagram.len(),
            minimum: MANDATORY_HEADER_LEN,
        });
    }

    if datagram.get(..LIBUDEV_PREFIX.len()) != Some(LIBUDEV_PREFIX) {
        return Err(UdevParseError::InvalidPrefix);
    }

    let magic =
        read_u32_be(datagram, 8).ok_or(UdevParseError::TruncatedHeader {
            actual: datagram.len(),
            minimum: MANDATORY_HEADER_LEN,
        })?;
    if magic != LIBUDEV_MAGIC {
        return Err(UdevParseError::InvalidMagic { actual: magic });
    }

    let header_size =
        read_u32_ne(datagram, 12).ok_or(UdevParseError::TruncatedHeader {
            actual: datagram.len(),
            minimum: MANDATORY_HEADER_LEN,
        })?;
    let properties_offset = read_u32_ne(datagram, PROPERTIES_OFFSET_OFFSET)
        .ok_or(UdevParseError::TruncatedHeader {
            actual: datagram.len(),
            minimum: MANDATORY_HEADER_LEN,
        })?;
    let properties_length = read_u32_ne(datagram, PROPERTIES_LENGTH_OFFSET)
        .ok_or(UdevParseError::TruncatedHeader {
            actual: datagram.len(),
            minimum: MANDATORY_HEADER_LEN,
        })?;

    let header_size_usize = usize::try_from(header_size).map_err(|_| {
        UdevParseError::InvalidHeaderLayout {
            header_size,
            properties_offset,
            datagram_len: datagram.len(),
        }
    })?;
    let properties_offset_usize =
        usize::try_from(properties_offset).map_err(|_| {
            UdevParseError::InvalidHeaderLayout {
                header_size,
                properties_offset,
                datagram_len: datagram.len(),
            }
        })?;

    if header_size_usize < MANDATORY_HEADER_LEN
        || header_size_usize > datagram.len()
        || properties_offset_usize < header_size_usize
        || properties_offset_usize > datagram.len()
    {
        return Err(UdevParseError::InvalidHeaderLayout {
            header_size,
            properties_offset,
            datagram_len: datagram.len(),
        });
    }

    let properties_end = properties_offset_usize
        .checked_add(usize::try_from(properties_length).map_err(|_| {
            UdevParseError::InvalidPropertiesRange {
                offset: properties_offset,
                length: properties_length,
                datagram_len: datagram.len(),
            }
        })?)
        .ok_or(UdevParseError::InvalidPropertiesRange {
            offset: properties_offset,
            length: properties_length,
            datagram_len: datagram.len(),
        })?;

    if properties_end != datagram.len() {
        return Err(UdevParseError::InvalidPropertiesRange {
            offset: properties_offset,
            length: properties_length,
            datagram_len: datagram.len(),
        });
    }

    let properties = datagram
        .get(properties_offset_usize..properties_end)
        .ok_or(UdevParseError::InvalidPropertiesRange {
            offset: properties_offset,
            length: properties_length,
            datagram_len: datagram.len(),
        })?;

    event_from_properties(parse_properties(properties)?, UdevEventSource::Udev)
}

fn decode_kernel(datagram: &[u8]) -> Result<UdevEvent, UdevParseError> {
    let header_end = datagram
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(UdevParseError::MissingNulTerminator { offset: 0 })?;
    let header = datagram
        .get(..header_end)
        .ok_or(UdevParseError::InvalidKernelHeader)?;

    let separator = header
        .iter()
        .position(|byte| *byte == b'@')
        .ok_or(UdevParseError::InvalidKernelHeader)?;
    let action = header
        .get(..separator)
        .ok_or(UdevParseError::InvalidKernelHeader)?;
    let devpath = header
        .get(separator.saturating_add(1)..)
        .ok_or(UdevParseError::InvalidKernelHeader)?;

    if action.is_empty() || !devpath.starts_with(b"/") {
        return Err(UdevParseError::InvalidKernelHeader);
    }

    let properties_offset = header_end.saturating_add(1);
    let properties = datagram
        .get(properties_offset..)
        .ok_or(UdevParseError::InvalidKernelHeader)?;
    let properties = parse_properties(properties)?;
    let event = event_from_properties(properties, UdevEventSource::Kernel)?;

    if event.action.as_bytes() != action {
        return Err(UdevParseError::ConflictingProperty { name: "ACTION" });
    }
    if event.devpath.as_os_str().as_bytes() != devpath {
        return Err(UdevParseError::ConflictingProperty { name: "DEVPATH" });
    }

    Ok(event)
}

fn event_from_properties(
    properties: BTreeMap<OsString, OsString>,
    source: UdevEventSource,
) -> Result<UdevEvent, UdevParseError> {
    let action_bytes = required_property(&properties, "ACTION")?;
    let action = std::str::from_utf8(action_bytes)
        .map_err(|_| UdevParseError::InvalidPropertyEncoding {
            name: "ACTION",
        })?
        .to_owned();
    if action.is_empty() {
        return Err(UdevParseError::EmptyAction);
    }

    let devpath_bytes = required_property(&properties, "DEVPATH")?;
    if devpath_bytes.is_empty() || !devpath_bytes.starts_with(b"/") {
        return Err(UdevParseError::InvalidDevpath);
    }
    let devpath = PathBuf::from(OsString::from_vec(devpath_bytes.to_vec()));

    Ok(UdevEvent {
        action,
        devpath,
        properties,
        source,
    })
}

fn required_property<'a>(
    properties: &'a BTreeMap<OsString, OsString>,
    name: &'static str,
) -> Result<&'a [u8], UdevParseError> {
    properties
        .get(OsStr::new(name))
        .map(|value| value.as_os_str().as_bytes())
        .ok_or(UdevParseError::MissingProperty { name })
}

fn parse_properties(
    bytes: &[u8],
) -> Result<BTreeMap<OsString, OsString>, UdevParseError> {
    let mut properties = BTreeMap::new();
    let mut offset = 0;

    while offset < bytes.len() {
        let record_offset = offset;
        let remaining =
            bytes
                .get(offset..)
                .ok_or(UdevParseError::MalformedProperty {
                    offset: record_offset,
                })?;
        let length = remaining.iter().position(|byte| *byte == 0).ok_or(
            UdevParseError::MissingNulTerminator {
                offset: record_offset,
            },
        )?;
        let record_end = offset.checked_add(length).ok_or(
            UdevParseError::MalformedProperty {
                offset: record_offset,
            },
        )?;
        let mut record = bytes.get(offset..record_end).ok_or(
            UdevParseError::MalformedProperty {
                offset: record_offset,
            },
        )?;

        offset = record_end.saturating_add(1);

        if let Some(newline) =
            record.iter().position(|byte| matches!(byte, b'\n' | b'\r'))
        {
            record = record.get(..newline).ok_or(
                UdevParseError::MalformedProperty {
                    offset: record_offset,
                },
            )?;
        }

        if record.is_empty() {
            continue;
        }

        let equals = record.iter().position(|byte| *byte == b'=').ok_or(
            UdevParseError::MalformedProperty {
                offset: record_offset,
            },
        )?;
        let name =
            record
                .get(..equals)
                .ok_or(UdevParseError::MalformedProperty {
                    offset: record_offset,
                })?;
        let value = record.get(equals.saturating_add(1)..).ok_or(
            UdevParseError::MalformedProperty {
                offset: record_offset,
            },
        )?;

        if name.is_empty() {
            return Err(UdevParseError::MalformedProperty {
                offset: record_offset,
            });
        }

        properties.insert(
            OsString::from_vec(name.to_vec()),
            OsString::from_vec(value.to_vec()),
        );
    }

    Ok(properties)
}

fn read_u32_ne(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let value: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_ne_bytes(value))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let value: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(value))
}
