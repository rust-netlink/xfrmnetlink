// SPDX-License-Identifier: MIT

use std::{future::Future, sync::Arc};

use futures::{Stream, StreamExt};

use crate::{Error, PolicyHandle, StateHandle};
use netlink_packet_core::NetlinkMessage;
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::{sys::SocketAddr, ConnectionHandle, NetlinkProtoError};

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Handle(ConnectionHandle<XfrmMessage>);

impl Handle {
    pub(crate) fn new(conn: ConnectionHandle<XfrmMessage>) -> Self {
        Handle(conn)
    }

    pub fn request(
        &self,
        message: NetlinkMessage<XfrmMessage>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<XfrmMessage>, Error>>
            + Send
            // `use<>` captures no generic parameters or lifetimes, so the
            // returned stream does not borrow `self`.
            + use<>,
        Error,
    > {
        let stream = self
            .0
            .request(message, SocketAddr::new(0, 0))
            .map_err(Error::NetlinkProtoError)?;
        Ok(stream.map(|result| result.map_err(Error::NetlinkProtoError)))
    }

    /// Resolves once the underlying connection has terminated.
    ///
    /// Yields `Ok(())` after a clean shutdown, or the terminal error that
    /// stopped the connection.
    pub fn closed(
        &self,
    ) -> impl Future<Output = Result<(), Arc<NetlinkProtoError>>>
           + Send
           // `use<>` captures no generic parameters or lifetimes, so the
           // returned future does not borrow `self`.
           + use<> {
        self.0.closed()
    }

    pub fn notify(&self, msg: NetlinkMessage<XfrmMessage>) -> Result<(), Error> {
        self.0
            .notify(msg, SocketAddr::new(0, 0))
            .map_err(Error::NetlinkProtoError)?;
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
