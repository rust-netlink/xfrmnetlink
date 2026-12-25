// SPDX-License-Identifier: MIT

//! This example opens a netlink socket, listens for xfrm events, and prints the received messages.

use futures::stream::StreamExt;
use netlink_packet_core::NetlinkPayload;
use netlink_proto::sys::{AsyncSocket, SocketAddr};
use xfrmnetlink::new_connection;

#[tokio::main]
async fn main() -> Result<(), String> {
    // Open the netlink socket
    let (connection, _, mut messages) = new_connection().map_err(|e| format!("{}", e))?;

    // Can specify various XFRMNLGRP_* flags to specify specific messages to listen for.
    let xfrmgrp_flags: u32 = u32::MAX;

    // A netlink socket address is created with said flags.
    let addr = SocketAddr::new(0, xfrmgrp_flags);

    // Said address is bound so new conenctions and thus new message broadcasts can be received.
    connection
        .socket_ref()
        .socket_ref()
        .bind(&addr)
        .expect("failed to bind");

    //connection.socket_ref().socket_ref().set_listen_all_namespaces(true).map_err(|e| format!("{}", e))?;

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
            // Could match on XfrmMessage enum variants to print something unique
            match xfrm_msg {
                //XfrmMessage::NewSa(_m) => {}
                _ => println!("XFRM event message - {:?}", xfrm_msg),
            };
        } else {
            println!("Other netlink message - {:?}", payload);
        }
    }
    Ok(())
}
