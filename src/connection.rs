// SPDX-License-Identifier: MIT

use std::io;

use crate::Handle;
use netlink_packet_xfrm::{XfrmMessage, XfrmMulticastGroup};
use netlink_proto::{
    sys::{AsyncSocket, SocketAddr},
    Connection, NetlinkUnsolicitedStream,
};

const NETLINK_XFRM: i32 = libc::NETLINK_XFRM;

/// Create a new XFRM netlink connection.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on a best-effort
/// basis. On kernels that support it, errors returned by the handle include
/// the kernel's human-readable error message. Connection creation still
/// succeeds on kernels without extended ACK support.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<XfrmMessage>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)> {
    new_connection_with_socket()
}

/// Create a new XFRM netlink connection joined to the given multicast groups.
///
/// This is the equivalent of binding the socket to the `XFRMNLGRP_*` groups
/// for listening to asynchronous XFRM notifications. Use
/// [`Notification::decode`](crate::Notification::decode) to convert the
/// received messages into typed notifications.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_multicast_connection(
    groups: &[XfrmMulticastGroup],
) -> io::Result<(
    Connection<XfrmMessage>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)> {
    new_multicast_connection_with_socket(groups)
}

/// Create a new XFRM netlink connection using a custom socket type.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on the socket on a
/// best-effort basis.
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<XfrmMessage, S>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        netlink_proto::new_connection_with_socket::<XfrmMessage, S>(NETLINK_XFRM)
            .map_err(io::Error::other)?;
    // The kernel reports an interrupted or failed dump in NLMSG_DONE;
    // forward successful Done messages too so dump streams can inspect the
    // header flags before ending.
    conn.set_forward_done(true);
    try_enable_ext_ack(&conn);
    Ok((conn, Handle::new(handle), messages))
}

/// Create a new XFRM netlink connection joined to the given multicast groups
/// using a custom socket type.
///
/// Use [`Notification::decode`](crate::Notification::decode) to convert the
/// received messages into typed notifications.
#[allow(clippy::type_complexity)]
pub fn new_multicast_connection_with_socket<S>(
    groups: &[XfrmMulticastGroup],
) -> io::Result<(
    Connection<XfrmMessage, S>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        netlink_proto::new_connection_with_socket::<XfrmMessage, S>(NETLINK_XFRM)
            .map_err(io::Error::other)?;
    // See `new_connection_with_socket`: dump termination messages must be
    // forwarded to inspect `NLM_F_DUMP_INTR`.
    conn.set_forward_done(true);
    try_enable_ext_ack(&conn);

    let all_groups = multicast_group_mask(groups)?;
    let addr = SocketAddr::new(0, all_groups);
    conn.socket_ref().socket_ref().bind(&addr)?;

    for group in groups {
        let group_id = u32::from(*group);
        if group_id > 31 {
            conn.socket_ref().socket_ref().add_membership(group_id)?;
        }
    }

    Ok((conn, Handle::new(handle), messages))
}

/// Create an XFRM netlink connection from an existing socket.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on the supplied
/// socket on a best-effort basis.
#[allow(clippy::type_complexity)]
pub fn from_socket<S>(
    socket: S,
) -> (
    Connection<XfrmMessage, S>,
    Handle,
    NetlinkUnsolicitedStream<XfrmMessage>,
)
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) = netlink_proto::from_socket(socket);
    // See `new_connection_with_socket`: dump termination messages must be
    // forwarded to inspect `NLM_F_DUMP_INTR`.
    conn.set_forward_done(true);
    try_enable_ext_ack(&conn);
    (conn, Handle::new(handle), messages)
}

fn multicast_group_mask(groups: &[XfrmMulticastGroup]) -> io::Result<u32> {
    let mut mask = 0u32;
    for group in groups {
        let group_id = u32::from(*group);
        if group_id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid XFRM multicast group 0",
            ));
        }
        if group_id <= 31 {
            mask |= 1 << (group_id - 1);
        }
    }
    Ok(mask)
}

fn try_enable_ext_ack<S>(conn: &Connection<XfrmMessage, S>)
where
    S: AsyncSocket,
{
    // Extended ACK reporting makes the kernel append a human-readable error
    // message and details about the offending attribute to NLMSG_ERROR
    // replies. It is a diagnostic aid only: older kernels or other netlink
    // implementations may reject the socket option, so connection setup must
    // still succeed without it.
    if let Err(err) = conn.set_ext_ack(true) {
        log::debug!("failed to enable NETLINK_EXT_ACK: {err}");
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_xfrm::XfrmMulticastGroup;

    use super::multicast_group_mask;

    #[test]
    fn multicast_groups_use_legacy_mask_and_membership() {
        assert_eq!(
            multicast_group_mask(&[XfrmMulticastGroup::Acquire, XfrmMulticastGroup::Policy,])
                .unwrap(),
            (1 << 0) | (1 << 3)
        );
        assert_eq!(
            multicast_group_mask(&[XfrmMulticastGroup::Other(32)]).unwrap(),
            0
        );
        assert!(multicast_group_mask(&[XfrmMulticastGroup::Other(0)]).is_err());
    }

    #[cfg(all(test, feature = "tokio_socket", target_os = "linux"))]
    mod connection_tests {
        use netlink_proto::sys::AsyncSocket;

        use super::super::{from_socket, new_connection, NETLINK_XFRM};

        #[tokio::test]
        async fn connection_constructors_enable_extended_ack() {
            // Extended ACK is best effort. Skip when the running kernel does
            // not support the socket option.
            if <netlink_proto::sys::TokioSocket as AsyncSocket>::new(NETLINK_XFRM)
                .unwrap()
                .socket_ref()
                .set_ext_ack(true)
                .is_err()
            {
                return;
            }

            let (connection, _handle, _) = new_connection().unwrap();
            assert!(connection.get_ext_ack().unwrap());

            let socket =
                <netlink_proto::sys::TokioSocket as AsyncSocket>::new(NETLINK_XFRM).unwrap();
            let (connection, _handle, _) = from_socket(socket);
            assert!(connection.get_ext_ack().unwrap());
        }
    }
}
