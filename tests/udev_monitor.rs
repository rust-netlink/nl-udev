// SPDX-License-Identifier: MIT

use std::{
    path::Path,
    process::{Command, ExitStatus},
    time::Duration,
};

use nl_udev::{UdevEventSource, UdevMonitor};
use tokio::time::{Instant, timeout};

fn has_required_environment() -> bool {
    if !Path::new("/run/udev/control").exists() {
        eprintln!("skipping: systemd-udevd is not running");
        return false;
    }

    if Command::new("udevadm").arg("--version").output().is_err() {
        eprintln!("skipping: udevadm is not installed");
        return false;
    }

    if !nix::unistd::geteuid().is_root() {
        let sudo_works = Command::new("sudo")
            .args(["-n", "true"])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !sudo_works {
            eprintln!("skipping: root or passwordless sudo is required");
            return false;
        }
    }

    true
}

fn udevadm(args: &[&str]) -> Command {
    if nix::unistd::geteuid().is_root() {
        let mut command = Command::new("udevadm");
        command.args(args);
        command
    } else {
        let mut command = Command::new("sudo");
        command.arg("-n").arg("udevadm").args(args);
        command
    }
}

fn trigger_lo_change() -> ExitStatus {
    udevadm(&["trigger", "--action=change", "/sys/class/net/lo"])
        .status()
        .expect("run udevadm trigger")
}

#[tokio::test]
async fn exposes_effective_receive_buffer_size() {
    let mut monitor = UdevMonitor::with_receive_buffer_size(1024 * 1024);
    let size = monitor
        .effective_receive_buffer_size()
        .expect("create the monitor socket");

    assert!(size > 0);
}

#[tokio::test]
async fn receives_lo_change_event() {
    if !has_required_environment() {
        return;
    }

    let mut monitor = UdevMonitor::new();
    let receive_buffer_size = monitor
        .effective_receive_buffer_size()
        .expect("create the monitor socket");
    assert!(receive_buffer_size > 0);

    // `udevadm test` only simulates rule processing and does not emit a
    // netlink event. `udevadm trigger` writes the sysfs uevent attribute,
    // which produces a real kernel event and a processed udev event.
    let status = trigger_lo_change();
    assert!(status.success(), "udevadm trigger failed: {status}");

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for the loopback change event"
        );

        let event = timeout(remaining, monitor.poll())
            .await
            .expect("timed out waiting for the loopback change event")
            .expect("receive the loopback change event");

        if event.is_events_lost() {
            eprintln!("netlink receive queue overflowed; still waiting");
            continue;
        }

        if event.action() == "change"
            && event.devpath() == Path::new("/devices/virtual/net/lo")
        {
            assert_eq!(event.subsystem(), Some("net"));
            assert_eq!(event.source(), UdevEventSource::Udev);
            return;
        }
    }
}
