// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{StreamExt, TryStream},
    FutureExt,
};
use std::net::IpAddr;

use crate::{try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAddressFilter, XfrmAttribute, XfrmGetDumpMessage, XfrmMark, XfrmMessage,
    XfrmStateDelGetMessage, XfrmStateModifyMessage, XfrmStateProtocol,
};

/// A request to get xfrm state. This is equivalent to the `ip xfrm state get` command.
#[non_exhaustive]
pub struct StateGetRequest {
    handle: Handle,
    message: XfrmStateDelGetMessage,
}

impl StateGetRequest {
    pub(crate) fn new(handle: Handle, src_addr: IpAddr, dst_addr: IpAddr) -> Self {
        let mut message = XfrmStateDelGetMessage::default();

        message
            .attributes
            .push(XfrmAttribute::SourceAddress(XfrmAddress::from(src_addr)));

        message.user_sa_id = message.user_sa_id.with_destination(dst_addr);

        StateGetRequest { handle, message }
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

    /// Execute the request
    pub fn execute(self) -> impl TryStream<Ok = XfrmStateModifyMessage, Error = Error> {
        let StateGetRequest {
            mut handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetSa(message));
        req.header.flags = NLM_F_REQUEST;

        // A successful state Get request returns with a NewSa response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg?, XfrmMessage::NewSa))))
            }
            Err(e) => Either::Right(future::err::<XfrmStateModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmStateDelGetMessage {
        &mut self.message
    }
}

/// A request to dump xfrm states. This is equivalent to the `ip xfrm state list` command.
#[non_exhaustive]
pub struct StateGetDumpRequest {
    handle: Handle,
    message: XfrmGetDumpMessage,
}

impl StateGetDumpRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmGetDumpMessage::default();

        StateGetDumpRequest { handle, message }
    }

    pub fn address_filter(
        mut self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Self {
        let addr_filter = XfrmAddressFilter::default()
            .with_source_prefix(src_addr, src_prefix_len)
            .with_destination_prefix(dst_addr, dst_prefix_len);

        self.message
            .attributes
            .push(XfrmAttribute::AddressFilter(addr_filter));
        self
    }

    /// Execute the request
    pub fn execute(self) -> impl TryStream<Ok = XfrmStateModifyMessage, Error = Error> {
        let StateGetDumpRequest {
            mut handle,
            message,
        } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetDumpSa(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

        // A successful state Get with dump flag request returns with a NewSa response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg?, XfrmMessage::NewSa))))
            }
            Err(e) => Either::Right(future::err::<XfrmStateModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmGetDumpMessage {
        &mut self.message
    }
}
