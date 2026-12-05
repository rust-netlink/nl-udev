// SPDX-License-Identifier: MIT

use nl_udev::UdevMonitor;

#[tokio::main]
async fn main() {
    let mut monitor = UdevMonitor::new();

    loop {
        match monitor.poll().await {
            Ok(event) if event.is_events_lost() => {
                eprintln!("the kernel dropped udev events");
            }
            Ok(event) => println!("{event:#?}"),
            Err(error) if error.is_recoverable() => {
                eprintln!("recoverable udev error: {error}");
            }
            Err(error) => {
                eprintln!("fatal udev error: {error}");
                break;
            }
        }
    }
}
