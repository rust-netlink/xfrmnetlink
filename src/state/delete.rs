// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;
use std::net::IpAddr;

use crate::{
    replace_attribute, try_nl, validate_address_pair, validate_state_protocol, Error, Handle,
};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAttribute, XfrmMark, XfrmMessage, XfrmStateDelGetMessage, XfrmStateProtocol,
    XfrmUserSaId,
};

/// A request to delete xfrm state. This is equivalent to the `ip xfrm state delete` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateDeleteRequest {
    handle: Handle,
    message: XfrmStateDelGetMessage,
}

impl StateDeleteRequest {
    pub(crate) fn new(
        handle: Handle,
        src_addr: IpAddr,
        dst_addr: IpAddr,
        protocol: XfrmStateProtocol,
        spi: u32,
    ) -> Result<Self, Error> {
        validate_address_pair(src_addr, dst_addr)?;
        let protocol = validate_state_protocol(protocol)?;
        let mut message = XfrmStateDelGetMessage::new(XfrmUserSaId::new(dst_addr, spi, protocol));

        message
            .attributes
            .push(XfrmAttribute::SourceAddress(XfrmAddress::from(src_addr)));

        Ok(StateDeleteRequest { handle, message })
    }

    // Delete and Get won't work to find/retrieve the state in the kernel
    // if mask is set incorrectly during the state Add. i.e. if the mask
    // is set in such a way that it doesn't cover the mark, a full flush
    // may be needed to delete it.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let StateDeleteRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::DelSa(message));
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
    pub fn execute_noack(self) -> Result<(), Error> {
        let StateDeleteRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::DelSa(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmStateDelGetMessage {
        &mut self.message
    }
}
