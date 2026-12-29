// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;

use crate::{try_nl, Handle, XfrmError};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{XfrmMessage, XfrmStateFilterProtocol, XfrmStateFlushMessage};

/// A request to flush xfrm states. This is equivalent to the `ip xfrm state flush` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateFlushRequest {
    handle: Handle,
    message: XfrmStateFlushMessage,
}

impl StateFlushRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmStateFlushMessage::default();

        StateFlushRequest { handle, message }
    }

    /// Restrict the flush to a transform protocol filter.
    ///
    /// Use [`XfrmStateFilterProtocol::IpsecAny`] to flush AH, ESP, and
    /// IPComp states, or [`XfrmStateFilterProtocol::Wildcard`] to flush
    /// every protocol.
    pub fn protocol(mut self, protocol: impl Into<XfrmStateFilterProtocol>) -> Self {
        self.message.protocol = protocol.into();
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), XfrmError> {
        let StateFlushRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::FlushSa(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;
        while let Some(message) = response.next().await {
            try_nl!(message);
        }
        Ok(())
    }

    /// Send the request without waiting for an ACK response.
    ///
    /// This uses [`Handle::notify`] and does not track a response. Kernel
    /// errors are delivered to the connection's unsolicited message stream
    /// instead of being returned from this method. Use [`Self::execute`] when
    /// the caller needs to observe kernel errors.
    pub fn execute_noack(self) -> Result<(), XfrmError> {
        let StateFlushRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::FlushSa(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmStateFlushMessage {
        &mut self.message
    }
}
