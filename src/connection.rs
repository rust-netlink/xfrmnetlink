// SPDX-License-Identifier: MIT

use std::io;

use crate::Handle;
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::{sys::AsyncSocket, Connection, NetlinkUnsolicitedStream};

const NETLINK_XFRM: i32 = libc::NETLINK_XFRM;

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<XfrmMessage>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)> {
    new_connection_with_socket()
}

#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<XfrmMessage, S>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)>
where
    S: AsyncSocket,
{
    let (conn, handle, messages) =
        netlink_proto::new_connection_with_socket::<XfrmMessage, S>(NETLINK_XFRM)
            .map_err(io::Error::other)?;
    Ok((conn, Handle::new(handle), messages))
}
