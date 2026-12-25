// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{try_xfrmnl, validate_address_pair, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAttribute, XfrmMark, XfrmMessage, XfrmStateDelGetMessage,
    XfrmStateModifyMessage, XfrmStateProtocol,
};

/// A request to look up one xfrm state. This is equivalent to the
/// `ip xfrm state get` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateLookupRequest {
    handle: Handle,
    message: XfrmStateDelGetMessage,
}

impl StateLookupRequest {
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

        Ok(StateLookupRequest { handle, message })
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

    /// Execute the lookup request.
    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<XfrmStateModifyMessage, Error>> + Send {
        let StateLookupRequest { handle, message } = self;

        let req = request(message);

        // A successful state lookup returns a NewSa response.
        match handle.request(req) {
            Ok(response) => Either::Left(response.map(move |msg| {
                Ok(try_xfrmnl!(msg?, XfrmMessage::NewSa))
            })),
            Err(e) => Either::Right(
                future::err::<XfrmStateModifyMessage, Error>(e).into_stream(),
            ),
        }
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmStateDelGetMessage {
        &mut self.message
    }
}

fn request(message: XfrmStateDelGetMessage) -> NetlinkMessage<XfrmMessage> {
    let mut req = NetlinkMessage::from(XfrmMessage::GetSa(message));
    req.header.flags = NLM_F_REQUEST;
    req
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
    use netlink_packet_xfrm::XfrmStateDelGetMessage;

    use super::request;

    #[test]
    fn lookup_does_not_set_dump() {
        let req = request(XfrmStateDelGetMessage::default());
        assert_eq!(req.header.flags, NLM_F_REQUEST);
        assert_eq!(req.header.flags & NLM_F_DUMP, 0);
    }
}
