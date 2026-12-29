// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{replace_attribute, try_xfrmnl, Handle, XfrmError};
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
    pub(crate) fn new(
        handle: Handle,
        src_addr: IpAddr,
        dst_addr: IpAddr,
    ) -> Result<Self, XfrmError> {
        let info = XfrmUserSaInfo::new(src_addr, dst_addr).map_err(XfrmError::from)?;
        let mut spi_info = XfrmUserSpiInfo::default();
        spi_info.info = info;
        spi_info.info.id.spi = 0;
        let message = XfrmAllocSpiMessage::new(spi_info);

        Ok(StateAllocSpiRequest { handle, message })
    }

    /// Set the transform protocol for the allocated SPI.
    ///
    /// Returns an error if the current SPI range is invalid for the
    /// protocol.
    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Result<Self, XfrmError> {
        self.message
            .spi_info
            .set_protocol(protocol.into())
            .map_err(XfrmError::from)?;
        Ok(self)
    }
    /// Set the inclusive SPI range to allocate from.
    ///
    /// Returns an error if `spi_min` is greater than `spi_max` or if an
    /// IPComp range exceeds the 16-bit SPI maximum.
    pub fn spi_range(mut self, spi_min: u32, spi_max: u32) -> Result<Self, XfrmError> {
        self.message
            .spi_info
            .set_spi_range(spi_min, spi_max)
            .map_err(XfrmError::from)?;
        Ok(self)
    }
    /// Set the XFRM mode of the state to allocate.
    pub fn mode(mut self, mode: impl Into<XfrmMode>) -> Self {
        self.message.spi_info.info.mode = mode.into();
        self
    }
    /// Set the mark and mask (`XFRMA_MARK`) used to select the state.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }
    /// Set the request ID (`reqid`) of the state to allocate.
    pub fn reqid(mut self, reqid: u32) -> Self {
        self.message.spi_info.info.reqid = reqid;
        self
    }
    /// Set the sequence number of the acquire request to allocate the SPI for.
    ///
    /// Use [`AcquireNotification::seq`](crate::AcquireNotification::seq). The
    /// kernel falls back to matching the other parameters if no pending
    /// request has this sequence number.
    pub fn seq(mut self, seq: u32) -> Self {
        self.message.spi_info.info.seq = seq;
        self
    }
    /// Set the interface ID (`XFRMA_IF_ID`) the state is bound to.
    ///
    /// This is not exposed by iproute2, but the kernel accepts it.
    pub fn ifid(mut self, ifid: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::IfId(_)),
            XfrmAttribute::IfId(ifid),
        );
        self
    }

    /// Execute the request
    pub fn execute(self) -> impl Stream<Item = Result<XfrmStateModifyMessage, XfrmError>> + Send {
        let StateAllocSpiRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::AllocSpi(message));
        req.header.flags = NLM_F_REQUEST;

        // A successful alloc spi request returns with a NewSa response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg, XfrmMessage::NewSa))))
            }
            Err(e) => {
                Either::Right(future::err::<XfrmStateModifyMessage, XfrmError>(e).into_stream())
            }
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
