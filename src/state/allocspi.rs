// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{replace_attribute, try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAllocSpiMessage, XfrmAttribute, XfrmMark, XfrmMessage, XfrmMode, XfrmStateModifyMessage,
    XfrmStateProtocol, XfrmUserSaInfo, XfrmUserSpiInfo,
};

/// A request to allocate a SPI for an xfrm state. This is equivalent to the `ip xfrm state allocspi` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateAllocSpiRequest {
    handle: Handle,
    message: XfrmAllocSpiMessage,
}

impl StateAllocSpiRequest {
    pub(crate) fn new(handle: Handle, src_addr: IpAddr, dst_addr: IpAddr) -> Result<Self, Error> {
        let info = XfrmUserSaInfo::new(src_addr, dst_addr).map_err(Error::Encode)?;
        let mut spi_info = XfrmUserSpiInfo::default();
        spi_info.info = info;
        spi_info.info.id.spi = 0;
        let message = XfrmAllocSpiMessage::new(spi_info);

        Ok(StateAllocSpiRequest { handle, message })
    }

    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Result<Self, Error> {
        self.message
            .spi_info
            .set_protocol(protocol.into())
            .map_err(Error::Encode)?;
        Ok(self)
    }
    pub fn spi_range(mut self, spi_min: u32, spi_max: u32) -> Result<Self, Error> {
        self.message
            .spi_info
            .set_spi_range(spi_min, spi_max)
            .map_err(Error::Encode)?;
        Ok(self)
    }
    pub fn mode(mut self, mode: impl Into<XfrmMode>) -> Self {
        self.message.spi_info.info.mode = mode.into();
        self
    }
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }
    pub fn reqid(mut self, reqid: u32) -> Self {
        self.message.spi_info.info.reqid = reqid;
        self
    }
    // Not sure how the kernel is using this, seems to always come back as 0.
    pub fn seq(mut self, seq: u32) -> Self {
        self.message.spi_info.info.seq = seq;
        self
    }
    // Not in iproute2, but kernel allows it
    pub fn ifid(mut self, ifid: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::IfId(_)),
            XfrmAttribute::IfId(ifid),
        );
        self
    }

    /// Execute the request
    pub fn execute(self) -> impl Stream<Item = Result<XfrmStateModifyMessage, Error>> + Send {
        let StateAllocSpiRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::AllocSpi(message));
        req.header.flags = NLM_F_REQUEST;

        // A successful alloc spi request returns with a NewSa response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg, XfrmMessage::NewSa))))
            }
            Err(e) => Either::Right(future::err::<XfrmStateModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmAllocSpiMessage {
        &mut self.message
    }
}
