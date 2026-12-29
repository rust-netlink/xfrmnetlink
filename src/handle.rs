// SPDX-License-Identifier: MIT

use std::{future::Future, sync::Arc};

use futures::{Stream, StreamExt};

use crate::{dump_stream::normalize_response_stream, PolicyHandle, StateHandle, XfrmError};
use netlink_packet_core::NetlinkMessage;
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::{sys::SocketAddr, ConnectionHandle, NetlinkProtoError};

/// A shared handle for sending XFRM requests over a netlink connection.
///
/// Cloning the handle produces another handle to the same connection.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Handle(ConnectionHandle<XfrmMessage>);

impl Handle {
    pub(crate) fn new(conn: ConnectionHandle<XfrmMessage>) -> Self {
        Handle(conn)
    }

    /// Send a request and return a stream of response messages.
    ///
    /// Kernel error replies are yielded as `NetlinkPayload::Error` items;
    /// the request builders translate them into [`XfrmError`] with
    /// [`ErrorKind::NetlinkError`](crate::ErrorKind::NetlinkError). Reply
    /// headers are checked for `NLM_F_DUMP_INTR` and overrun replies become
    /// [`ErrorKind::IncompleteDump`](crate::ErrorKind::IncompleteDump).
    /// Successful `NLMSG_DONE` terminators
    /// are consumed so the stream ends when the request completes
    /// (acknowledgment, end of dump, or a connection error).
    pub fn request(
        &self,
        message: NetlinkMessage<XfrmMessage>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<XfrmMessage>, XfrmError>>
            + Send
            // `use<>` captures no generic parameters or lifetimes, so the
            // returned stream does not borrow `self`.
            + use<>,
        XfrmError,
    > {
        let stream = self
            .0
            .request(message, SocketAddr::new(0, 0))
            .map_err(XfrmError::from)?;
        Ok(normalize_response_stream(
            stream.map(|result| result.map_err(XfrmError::from)),
        ))
    }

    /// Resolves once the underlying connection has terminated.
    ///
    /// Yields `Ok(())` after a clean shutdown, or the terminal error that
    /// stopped the connection. The connection terminates when its task is
    /// dropped or aborted, when the socket fails, or after every `Handle`
    /// clone and the unsolicited stream have been dropped. Once this
    /// future resolves, requests and notifications through any remaining
    /// clone fail, and the unsolicited stream ends after buffered messages
    /// are drained.
    ///
    /// Dropping one `Handle` clone does not stop the connection while
    /// other clones or the unsolicited stream remain.
    pub fn closed(
        &self,
    ) -> impl Future<Output = Result<(), Arc<NetlinkProtoError>>>
           + Send
           // `use<>` captures no generic parameters or lifetimes, so the
           // returned future does not borrow `self`.
           + use<> {
        self.0.closed()
    }

    /// Send a message without waiting for a response.
    ///
    /// This is fire-and-forget: the call reports only local encoding and
    /// send failures. Any kernel reply, including `NLMSG_ERROR`, is
    /// forwarded to the connection's unsolicited message stream instead
    /// of being returned here. Use a request builder or [`Handle::request`]
    /// when the caller needs to observe kernel errors.
    pub fn notify(&self, msg: NetlinkMessage<XfrmMessage>) -> Result<(), XfrmError> {
        self.0
            .notify(msg, SocketAddr::new(0, 0))
            .map_err(XfrmError::from)?;
        Ok(())
    }

    /// Create a new handle, specifically for policy requests (equivalent to `ip xfrm policy` commands)
    pub fn policy(&self) -> PolicyHandle {
        PolicyHandle::new(self.clone())
    }

    /// Create a new handle, specifically for state requests (equivalent to `ip xfrm state` commands)
    pub fn state(&self) -> StateHandle {
        StateHandle::new(self.clone())
    }
}
