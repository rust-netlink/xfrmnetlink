// SPDX-License-Identifier: MIT

#![allow(clippy::result_large_err)]

//! This example opens a netlink socket, listens for xfrm events, and prints the received messages.

use futures::stream::StreamExt;
use netlink_packet_core::NetlinkPayload;
use xfrmnetlink::new_multicast_connection;
use xfrmnetlink::packet_xfrm::XfrmMulticastGroup;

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
        let payload = message.payload;
        if let NetlinkPayload::InnerMessage(xfrm_msg) = payload {
            println!("XFRM event message - {:?}", xfrm_msg);
        } else {
            println!("Other netlink message - {:?}", payload);
        }
    }
    Ok(())
}
