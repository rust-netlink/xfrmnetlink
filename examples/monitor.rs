// SPDX-License-Identifier: MIT

//! This example opens a netlink socket, listens for xfrm events, and prints the received messages.

use futures::stream::StreamExt;
use netlink_packet_core::NetlinkPayload;
use xfrmnetlink::packet_xfrm::XfrmMulticastGroup;
use xfrmnetlink::{new_multicast_connection, Notification};

#[tokio::main]
async fn main() -> Result<(), String> {
    // Join every XFRM multicast group to receive all XFRM notifications.
    let groups = [
        XfrmMulticastGroup::Acquire,
        XfrmMulticastGroup::Expire,
        XfrmMulticastGroup::Sa,
        XfrmMulticastGroup::Policy,
        XfrmMulticastGroup::AsyncEvents,
        XfrmMulticastGroup::Report,
        XfrmMulticastGroup::Migrate,
        XfrmMulticastGroup::Mapping,
    ];
    let (connection, _handle, mut messages) =
        new_multicast_connection(&groups).map_err(|e| format!("{}", e))?;

    tokio::spawn(connection);

    while let Some(message) = messages.next().await {
        let (message, _) = match message {
            Ok(message) => message,
            Err(error) => {
                eprintln!("netlink connection failed: {}", error);
                break;
            }
        };
        match Notification::decode(&message) {
            Some(Notification::Acquire(acquire)) => println!("Acquire - {:?}", acquire),
            Some(Notification::Expire(expire)) => println!("Expire - {:?}", expire),
            Some(Notification::PolicyExpire(expire)) => println!("Policy expire - {:?}", expire),
            Some(Notification::Report(report)) => println!("Report - {:?}", report),
            _ => match message.payload {
                NetlinkPayload::InnerMessage(xfrm_msg) => {
                    println!("XFRM event message - {:?}", xfrm_msg)
                }
                payload => println!("Other netlink message - {:?}", payload),
            },
        }
    }
    Ok(())
}
