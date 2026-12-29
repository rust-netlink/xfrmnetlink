// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{try_xfrmnl, Handle, XfrmError};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddressFilter, XfrmAttribute, XfrmGetDumpMessage, XfrmMessage, XfrmStateFilterProtocol,
    XfrmStateModifyMessage,
};

/// A request to dump xfrm states. This is equivalent to the
/// `ip xfrm state list` command.
///
/// The kernel applies the address and protocol filters to the dump.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateDumpRequest {
    handle: Handle,
    message: XfrmGetDumpMessage,
}

impl StateDumpRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        StateDumpRequest {
            handle,
            message: XfrmGetDumpMessage::default(),
        }
    }

    /// Restrict the dump to a source and destination address prefix.
    pub fn address_filter(
        mut self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<Self, XfrmError> {
        set_address_filter(
            &mut self.message,
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )?;
        Ok(self)
    }

    /// Restrict the dump to states matching a transform protocol filter.
    ///
    /// [`XfrmStateFilterProtocol::IpsecAny`] matches AH, ESP, and IPComp
    /// states.
    pub fn protocol(mut self, protocol: impl Into<XfrmStateFilterProtocol>) -> Self {
        set_protocol(&mut self.message, protocol.into());
        self
    }

    /// Execute the dump request.
    pub fn execute(self) -> impl Stream<Item = Result<XfrmStateModifyMessage, XfrmError>> + Send {
        let StateDumpRequest { handle, message } = self;

        let req = request(message);

        // A successful state dump returns NewSa responses.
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
    pub fn message_mut(&mut self) -> &mut XfrmGetDumpMessage {
        &mut self.message
    }
}

fn set_address_filter(
    message: &mut XfrmGetDumpMessage,
    src_addr: IpAddr,
    src_prefix_len: u8,
    dst_addr: IpAddr,
    dst_prefix_len: u8,
) -> Result<(), XfrmError> {
    let addr_filter = XfrmAddressFilter::new(src_addr, src_prefix_len, dst_addr, dst_prefix_len)
        .map_err(XfrmError::from)?;
    message
        .attributes
        .retain(|attr| !matches!(attr, XfrmAttribute::AddressFilter(_)));
    message
        .attributes
        .push(XfrmAttribute::AddressFilter(addr_filter));
    Ok(())
}

fn set_protocol(message: &mut XfrmGetDumpMessage, protocol: XfrmStateFilterProtocol) {
    message
        .attributes
        .retain(|attr| !matches!(attr, XfrmAttribute::Protocol(_)));
    message.attributes.push(XfrmAttribute::Protocol(protocol));
}

fn request(message: XfrmGetDumpMessage) -> NetlinkMessage<XfrmMessage> {
    let mut req = NetlinkMessage::from(XfrmMessage::GetDumpSa(message));
    req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    req
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
    use netlink_packet_xfrm::{XfrmAttribute, XfrmGetDumpMessage, XfrmStateFilterProtocol};

    use super::request;

    #[test]
    fn dump_sets_request_and_dump_flags() {
        let req = request(XfrmGetDumpMessage::default());
        assert_eq!(req.header.flags, NLM_F_REQUEST | NLM_F_DUMP);
    }

    #[test]
    fn filters_replace_previous_attributes() {
        let src = Ipv4Addr::new(192, 0, 2, 1).into();
        let dst = Ipv4Addr::new(198, 51, 100, 1).into();
        let mut message = XfrmGetDumpMessage::default();
        super::set_address_filter(&mut message, src, 24, dst, 24).unwrap();
        super::set_address_filter(&mut message, src, 16, dst, 16).unwrap();
        super::set_protocol(&mut message, XfrmStateFilterProtocol::Esp);
        super::set_protocol(&mut message, XfrmStateFilterProtocol::Ah);

        assert_eq!(message.attributes.len(), 2);
        assert!(matches!(
            message.attributes[0],
            XfrmAttribute::AddressFilter(ref filter)
                if filter.prefixlen_s == 16 && filter.prefixlen_d == 16
        ));
        assert!(matches!(
            message.attributes[1],
            XfrmAttribute::Protocol(XfrmStateFilterProtocol::Ah)
        ));
    }
}
