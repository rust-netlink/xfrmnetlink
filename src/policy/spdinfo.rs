// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;

use crate::{try_nl, try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmGetSpdInfoMessage, XfrmInfoFlags, XfrmMessage, XfrmNewSpdInfoMessage, XfrmSpdHThresh,
    XfrmSpdInfoAttribute,
};

/// A request to get xfrm policy statistics. This is equivalent to the `ip xfrm policy count` command.
#[non_exhaustive]
pub struct PolicyGetSpdInfoRequest {
    handle: Handle,
    message: XfrmGetSpdInfoMessage,
}

impl PolicyGetSpdInfoRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmGetSpdInfoMessage::new(XfrmInfoFlags::All);

        PolicyGetSpdInfoRequest { handle, message }
    }

    /// Execute the request
    pub async fn execute(self) -> Result<XfrmNewSpdInfoMessage, Error> {
        let PolicyGetSpdInfoRequest {
            mut handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetSpdInfo(message));

        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        if let Some(msg) = response.next().await {
            return Ok(try_xfrmnl!(msg?, XfrmMessage::NewSpdInfo));
        }
        Err(Error::RequestFailed)
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmGetSpdInfoMessage {
        &mut self.message
    }
}

/// A request to set xfrm policy statistics. This is equivalent to the `ip xfrm policy set` command.
#[non_exhaustive]
pub struct PolicySetSpdInfoRequest {
    handle: Handle,
    message: XfrmNewSpdInfoMessage,
}

impl PolicySetSpdInfoRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmNewSpdInfoMessage::new(XfrmInfoFlags::All);

        PolicySetSpdInfoRequest { handle, message }
    }

    pub fn hthresh4(mut self, lbits: u8, rbits: u8) -> Self {
        if lbits <= 32 && rbits <= 32 {
            self.message
                .attributes
                .push(XfrmSpdInfoAttribute::SpdIpv4HThresh(XfrmSpdHThresh::new(
                    lbits, rbits,
                )));
        }
        self
    }

    pub fn hthresh6(mut self, lbits: u8, rbits: u8) -> Self {
        if lbits <= 128 && rbits <= 128 {
            self.message
                .attributes
                .push(XfrmSpdInfoAttribute::SpdIpv6HThresh(XfrmSpdHThresh::new(
                    lbits, rbits,
                )));
        }
        self
    }

    /// Execute the request
    pub async fn execute(self) -> Result<(), Error> {
        let PolicySetSpdInfoRequest {
            mut handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::NewSpdInfo(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        while let Some(msg) = response.next().await {
            try_nl!(msg?);
        }
        Ok(())
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmNewSpdInfoMessage {
        &mut self.message
    }
}
