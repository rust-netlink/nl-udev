// SPDX-License-Identifier: MIT

use std::os::unix::ffi::OsStrExt;

use crate::{ErrorKind, UdevEvent, UdevEventSource, error::UdevParseError};

const PROPERTIES: &[u8] = b"UDEV_DATABASE_VERSION=1\0\
    ACTION=change\0\
    DEVPATH=/devices/virtual/block/loop0\0\
    SUBSYSTEM=block\0\
    MAJOR=7\0\
    MINOR=0\0\
    DEVNAME=loop0\0\
    DEVTYPE=disk\0\
    SEQNUM=2677\0";

fn libudev_packet(properties: &[u8]) -> Vec<u8> {
    let mut packet = vec![0_u8; 40];
    packet
        .get_mut(..8)
        .expect("header prefix slice")
        .copy_from_slice(b"libudev\0");
    packet
        .get_mut(8..12)
        .expect("magic slice")
        .copy_from_slice(&0xfeed_cafe_u32.to_be_bytes());
    packet
        .get_mut(12..16)
        .expect("header size slice")
        .copy_from_slice(&40_u32.to_ne_bytes());
    packet
        .get_mut(16..20)
        .expect("properties offset slice")
        .copy_from_slice(&40_u32.to_ne_bytes());
    packet
        .get_mut(20..24)
        .expect("properties length slice")
        .copy_from_slice(&(properties.len() as u32).to_ne_bytes());
    packet.extend_from_slice(properties);
    packet
}

fn parse_error(packet: &[u8]) -> UdevParseError {
    UdevEvent::from_bytes_inner(packet)
        .expect_err("expected event parsing to fail")
}

#[test]
fn public_parse_error_uses_udev_error() {
    let error = UdevEvent::from_bytes(b"libudev\0")
        .expect_err("expected truncated header");

    assert_eq!(error.kind(), ErrorKind::Parse);
    assert!(error.msg().contains("truncated"));
}

#[test]
fn decodes_processed_udev_event() {
    let event = UdevEvent::from_bytes(&libudev_packet(PROPERTIES))
        .expect("valid event");

    assert_eq!(event.action(), "change");
    assert_eq!(
        event.devpath(),
        std::path::Path::new("/devices/virtual/block/loop0")
    );
    assert_eq!(event.source(), UdevEventSource::Udev);
    assert_eq!(event.subsystem(), Some("block"));
    assert_eq!(event.devtype(), Some("disk"));
    assert_eq!(event.devname(), Some("loop0"));
    assert_eq!(event.seqnum(), Some(2677));
    assert_eq!(event.property("MAJOR"), Some("7"));
}

#[test]
fn preserves_non_utf8_property_values() {
    let properties = b"ACTION=add\0\
        DEVPATH=/devices/example\0\
        SUBSYSTEM=mmc\0\
        MMC_NAME=H8G4a\x92\0\
        SEQNUM=1\0";
    let event = UdevEvent::from_bytes(&libudev_packet(properties))
        .expect("valid event");
    assert_eq!(event.property("MMC_NAME"), None);
    assert!(event.properties().all(|(name, _)| name != "MMC_NAME"));

    let value = event
        .property_raw(std::ffi::OsStr::new("MMC_NAME"))
        .expect("MMC_NAME");

    assert_eq!(value.as_bytes(), b"H8G4a\x92");
    assert!(event.properties_raw().any(|(name, value)| {
        name == std::ffi::OsStr::new("MMC_NAME")
            && value.as_bytes() == b"H8G4a\x92"
    }));
}

#[test]
fn preserves_additional_equals_in_values() {
    // The parser splits NAME=VALUE at the first '='. Every later '=' belongs
    // to the value and must be preserved.
    let properties = b"ACTION=add\0\
        DEVPATH=/devices/example\0\
        SUBSYSTEM=usb\0\
        MODALIAS=usb:v1234p5678d0001\0\
        VALUE=value=with=equals\0\
        SEQNUM=2\0";
    let event = UdevEvent::from_bytes(&libudev_packet(properties))
        .expect("valid event");

    assert_eq!(event.property("MODALIAS"), Some("usb:v1234p5678d0001"));
    assert_eq!(event.property("VALUE"), Some("value=with=equals"));
}

#[test]
fn permissively_accepts_minimal_event() {
    let properties = b"ACTION=future-action\0\
        DEVPATH=/devices/example\0\
        SEQNUM=0\0";
    let event = UdevEvent::from_bytes(&libudev_packet(properties))
        .expect("valid permissive event");

    assert_eq!(event.action(), "future-action");
    assert_eq!(event.devpath(), std::path::Path::new("/devices/example"));
    assert_eq!(event.subsystem(), None);
    assert_eq!(event.seqnum(), Some(0));
}

#[test]
fn rejects_wrong_magic() {
    let mut packet = libudev_packet(PROPERTIES);
    packet
        .get_mut(8..12)
        .expect("magic slice")
        .copy_from_slice(&0xdead_beef_u32.to_be_bytes());

    assert_eq!(
        parse_error(&packet),
        UdevParseError::InvalidMagic {
            actual: 0xdead_beef
        }
    );
}

#[test]
fn rejects_truncated_libudev_header() {
    assert_eq!(
        parse_error(b"libudev\0"),
        UdevParseError::TruncatedHeader {
            actual: 8,
            minimum: 24,
        }
    );
}

#[test]
fn rejects_properties_length_mismatch() {
    let mut packet = libudev_packet(PROPERTIES);
    let length = packet.len();
    packet
        .get_mut(20..24)
        .expect("properties length slice")
        .copy_from_slice(&((length - 40 + 1) as u32).to_ne_bytes());

    assert!(matches!(
        parse_error(&packet),
        UdevParseError::InvalidPropertiesRange { .. }
    ));
}

#[test]
fn rejects_missing_required_property() {
    let properties = b"DEVPATH=/devices/example\0SUBSYSTEM=test\0";

    assert_eq!(
        parse_error(&libudev_packet(properties)),
        UdevParseError::MissingProperty { name: "ACTION" }
    );
}

#[test]
fn rejects_invalid_properties_offset() {
    let mut packet = libudev_packet(PROPERTIES);
    packet
        .get_mut(16..20)
        .expect("properties offset slice")
        .copy_from_slice(&u32::MAX.to_ne_bytes());

    assert!(matches!(
        parse_error(&packet),
        UdevParseError::InvalidHeaderLayout { .. }
    ));
}

#[test]
fn rejects_missing_record_terminator() {
    let properties =
        b"ACTION=add\0DEVPATH=/devices/example\0SUBSYSTEM=usb\0SEQNUM=1";
    let expected_offset =
        b"ACTION=add\0DEVPATH=/devices/example\0SUBSYSTEM=usb\0".len();
    let mut packet = libudev_packet(properties);
    let length = packet.len();
    packet
        .get_mut(20..24)
        .expect("properties length slice")
        .copy_from_slice(&((length - 40) as u32).to_ne_bytes());

    assert_eq!(
        parse_error(&packet),
        UdevParseError::MissingNulTerminator {
            offset: expected_offset
        }
    );
}

#[test]
fn rejects_malformed_property() {
    let properties = b"ACTION=add\0DEVPATH=/devices/example\0BROKEN\0";
    let expected_offset = b"ACTION=add\0DEVPATH=/devices/example\0".len();

    assert_eq!(
        parse_error(&libudev_packet(properties)),
        UdevParseError::MalformedProperty {
            offset: expected_offset
        }
    );
}

#[test]
fn decodes_kernel_event() {
    let packet = b"add@/devices/virtual/net/lo\0\
        ACTION=add\0\
        DEVPATH=/devices/virtual/net/lo\0\
        SUBSYSTEM=net\0\
        INTERFACE=lo\0\
        SEQNUM=42\0";
    let event = UdevEvent::from_bytes(packet).expect("valid kernel event");

    assert_eq!(event.action(), "add");
    assert_eq!(
        event.devpath(),
        std::path::Path::new("/devices/virtual/net/lo")
    );
    assert_eq!(event.source(), UdevEventSource::Kernel);
    assert_eq!(event.seqnum(), Some(42));
}

#[test]
fn rejects_conflicting_kernel_header() {
    let packet = b"add@/devices/virtual/net/lo\0\
        ACTION=remove\0\
        DEVPATH=/devices/virtual/net/lo\0\
        SUBSYSTEM=net\0\
        SEQNUM=42\0";

    assert_eq!(
        parse_error(packet),
        UdevParseError::ConflictingProperty { name: "ACTION" }
    );
}

#[test]
fn truncated_inputs_do_not_panic() {
    let packet = libudev_packet(PROPERTIES);

    for length in 0..packet.len() {
        let truncated = packet.get(..length).expect("truncated packet slice");
        let _ = UdevEvent::from_bytes(truncated);
    }
}

const CAPTURED_EVENTS: &[(&[u8], &[u8], &str)] = &[
    (
        include_bytes!("fixtures/kernel-add.bin"),
        include_bytes!("fixtures/udev-add.bin"),
        "add",
    ),
    (
        include_bytes!("fixtures/kernel-change.bin"),
        include_bytes!("fixtures/udev-change.bin"),
        "change",
    ),
    (
        include_bytes!("fixtures/kernel-move.bin"),
        include_bytes!("fixtures/udev-move.bin"),
        "move",
    ),
    (
        include_bytes!("fixtures/kernel-online.bin"),
        include_bytes!("fixtures/udev-online.bin"),
        "online",
    ),
    (
        include_bytes!("fixtures/kernel-offline.bin"),
        include_bytes!("fixtures/udev-offline.bin"),
        "offline",
    ),
    (
        include_bytes!("fixtures/kernel-bind.bin"),
        include_bytes!("fixtures/udev-bind.bin"),
        "bind",
    ),
    (
        include_bytes!("fixtures/kernel-unbind.bin"),
        include_bytes!("fixtures/udev-unbind.bin"),
        "unbind",
    ),
    (
        include_bytes!("fixtures/kernel-remove.bin"),
        include_bytes!("fixtures/udev-remove.bin"),
        "remove",
    ),
];

#[test]
fn decodes_captured_kernel_and_udev_events() {
    for (kernel_bytes, udev_bytes, action) in CAPTURED_EVENTS {
        assert!(kernel_bytes.starts_with(action.as_bytes()));
        assert!(udev_bytes.starts_with(b"libudev\0"));

        let kernel =
            UdevEvent::from_bytes(kernel_bytes).expect("captured kernel event");
        let udev =
            UdevEvent::from_bytes(udev_bytes).expect("captured udev event");

        assert_eq!(kernel.action(), *action);
        assert_eq!(udev.action(), *action);
        assert_eq!(kernel.devpath(), udev.devpath());
        assert_eq!(kernel.subsystem(), Some("net"));
        assert_eq!(udev.subsystem(), Some("net"));
        assert_eq!(kernel.property("INTERFACE"), Some("nludev0"));
        assert_eq!(udev.property("INTERFACE"), Some("nludev0"));
        assert_eq!(kernel.seqnum(), udev.seqnum());
        assert_eq!(kernel.source(), UdevEventSource::Kernel);
        assert_eq!(udev.source(), UdevEventSource::Udev);
    }
}
