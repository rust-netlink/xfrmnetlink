// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{
    replace_attribute, try_xfrmnl, validate_address_pair, validate_state_protocol, Handle,
    XfrmError,
};
use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAttribute, XfrmMark, XfrmMessage, XfrmStateDelGetMessage,
    XfrmStateModifyMessage, XfrmStateProtocol, XfrmUserSaId,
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
        protocol: XfrmStateProtocol,
        spi: u32,
    ) -> Result<Self, XfrmError> {
        validate_address_pair(src_addr, dst_addr)?;
        let protocol = validate_state_protocol(protocol)?;
        let mut message = XfrmStateDelGetMessage::new(XfrmUserSaId::new(dst_addr, spi, protocol));

        message
            .attributes
            .push(XfrmAttribute::SourceAddress(XfrmAddress::from(src_addr)));

        Ok(StateLookupRequest { handle, message })
    }

    /// Set the mark and mask (`XFRMA_MARK`) used to identify the state.
    ///
    /// Lookup and delete will not find the state if the mask set when the
    /// state was added does not cover the mark; a full flush may be needed.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }

    /// Execute the lookup request.
    pub fn execute(self) -> impl Stream<Item = Result<XfrmStateModifyMessage, XfrmError>> + Send {
        let StateLookupRequest { handle, message } = self;

        let req = request(message);

        // A successful state lookup returns a NewSa response.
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
