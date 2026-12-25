// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;

use crate::{try_nl, try_xfrmnl, Error, Handle};
use netlink_packet_core::{EncodeError, EncodeErrorKind, NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmGetSpdInfoMessage, XfrmInfoFlags, XfrmMessage, XfrmNewSpdInfoMessage, XfrmSpdHThresh,
    XfrmSpdInfoAttribute,
};

/// A request to get xfrm policy statistics. This is equivalent to the `ip xfrm policy count` command.
#[derive(Debug, Clone)]
#[must_use]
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
        let PolicyGetSpdInfoRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetSpdInfo(message));

        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        if let Some(msg) = response.next().await {
            return Ok(try_xfrmnl!(msg, XfrmMessage::NewSpdInfo));
        }
        Err(Error::RequestFailed)
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmGetSpdInfoMessage {
        &mut self.message
    }
}

/// A request to set xfrm policy statistics. This is equivalent to the `ip xfrm policy set` command.
#[derive(Debug, Clone)]
#[must_use]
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

    /// Set the IPv4 SPD hash thresholds in bits
    /// (`XFRMA_SPD_IPV4_HTHRESH`).
    ///
    /// Returns an error if either value exceeds 32.
    pub fn hthresh4(mut self, lbits: u8, rbits: u8) -> Result<Self, Error> {
        if lbits > 32 || rbits > 32 {
            return Err(Error::Encode(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "IPv4 SPD hash threshold bits must be at most 32",
            )));
        }
        self.message
            .attributes
            .retain(|attr| !matches!(attr, XfrmSpdInfoAttribute::SpdIpv4HThresh(_)));
        self.message
            .attributes
            .push(XfrmSpdInfoAttribute::SpdIpv4HThresh(XfrmSpdHThresh::new(
                lbits, rbits,
            )));
        Ok(self)
    }

    /// Set the IPv6 SPD hash thresholds in bits
    /// (`XFRMA_SPD_IPV6_HTHRESH`).
    ///
    /// Returns an error if either value exceeds 128.
    pub fn hthresh6(mut self, lbits: u8, rbits: u8) -> Result<Self, Error> {
        if lbits > 128 || rbits > 128 {
            return Err(Error::Encode(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "IPv6 SPD hash threshold bits must be at most 128",
            )));
        }
        self.message
            .attributes
            .retain(|attr| !matches!(attr, XfrmSpdInfoAttribute::SpdIpv6HThresh(_)));
        self.message
            .attributes
            .push(XfrmSpdInfoAttribute::SpdIpv6HThresh(XfrmSpdHThresh::new(
                lbits, rbits,
            )));
        Ok(self)
    }

    /// Execute the request
    pub async fn execute(self) -> Result<(), Error> {
        let PolicySetSpdInfoRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::NewSpdInfo(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        while let Some(msg) = response.next().await {
            try_nl!(msg);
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
        let PolicySetSpdInfoRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::NewSpdInfo(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmNewSpdInfoMessage {
        &mut self.message
    }
}
