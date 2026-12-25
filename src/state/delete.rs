// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;
use std::net::IpAddr;

use crate::{try_nl, validate_address_pair, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAttribute, XfrmMark, XfrmMessage, XfrmStateDelGetMessage, XfrmStateProtocol,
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
    ) -> Result<Self, Error> {
        validate_address_pair(src_addr, dst_addr)?;
        let mut message = XfrmStateDelGetMessage::default();

        message
            .attributes
            .push(XfrmAttribute::SourceAddress(XfrmAddress::from(src_addr)));

        message.user_sa_id = message.user_sa_id.with_destination(dst_addr);

        Ok(StateDeleteRequest { handle, message })
    }

    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Self {
        self.message.user_sa_id.protocol = protocol.into();
        self
    }
    pub fn spi(mut self, spi: u32) -> Self {
        self.message.user_sa_id.spi = spi;
        self
    }

    // Delete and Get won't work to find/retrieve the state in the kernel
    // if mask is set incorrectly during the state Add. i.e. if the mask
    // is set in such a way that it doesn't cover the mark, a full flush
    // may be needed to delete it.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, mask)));
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let StateDeleteRequest {
            handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::DelSa(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        while let Some(message) = response.next().await {
            try_nl!(message);
        }
        Ok(())
    }

    /// Execute the request without waiting for an ACK response.
    pub fn execute_noack(self) -> Result<(), Error> {
        let StateDeleteRequest {
            handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::DelSa(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmStateDelGetMessage {
        &mut self.message
    }
}
