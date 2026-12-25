// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{StreamExt, TryStream},
    FutureExt,
};
use std::net::IpAddr;

use crate::{try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAllocSpiMessage, XfrmAttribute, XfrmMark, XfrmMessage, XfrmMode, XfrmStateModifyMessage,
    XfrmStateProtocol,
};

/// A request to allocate a SPI for an xfrm state. This is equivalent to the `ip xfrm state allocspi` command.
#[non_exhaustive]
pub struct StateAllocSpiRequest {
    handle: Handle,
    message: XfrmAllocSpiMessage,
}

impl StateAllocSpiRequest {
    pub(crate) fn new(handle: Handle, src_addr: IpAddr, dst_addr: IpAddr) -> Self {
        let mut message = XfrmAllocSpiMessage::default();

        message.spi_info.info = message
            .spi_info
            .info
            .with_source(src_addr)
            .with_destination(dst_addr);
        message.spi_info.info.id.spi = 0;

        StateAllocSpiRequest { handle, message }
    }

    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Self {
        let protocol = protocol.into();
        self.message.spi_info.info.id.protocol = protocol;
        // IPPROTO_COMP spi is 16-bit
        if protocol == XfrmStateProtocol::Comp && self.message.spi_info.max > 0xffff {
            self.message.spi_info.max = 0xffff;
        }
        self
    }
    pub fn spi_range(mut self, spi_min: u32, spi_max: u32) -> Self {
        self.message.spi_info.min = spi_min;
        if self.message.spi_info.info.id.protocol == XfrmStateProtocol::Comp && spi_max > 0xffff {
            self.message.spi_info.max = 0xffff;
        } else {
            self.message.spi_info.max = spi_max;
        }
        self
    }
    pub fn mode(mut self, mode: impl Into<XfrmMode>) -> Self {
        self.message.spi_info.info.mode = mode.into();
        self
    }
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, mask)));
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
        self.message.attributes.push(XfrmAttribute::IfId(ifid));
        self
    }

    /// Execute the request
    pub fn execute(self) -> impl TryStream<Ok = XfrmStateModifyMessage, Error = Error> {
        let StateAllocSpiRequest {
            mut handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::AllocSpi(message));
        req.header.flags = NLM_F_REQUEST;

        // A successful alloc spi request returns with a NewSa response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg?, XfrmMessage::NewSa))))
            }
            Err(e) => Either::Right(future::err::<XfrmStateModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmAllocSpiMessage {
        &mut self.message
    }
}
