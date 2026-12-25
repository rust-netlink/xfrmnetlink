// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use std::net::IpAddr;

use crate::{replace_attribute, security_context, selector, try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAttribute, XfrmIpProtocol, XfrmMark, XfrmMessage, XfrmPolicyDelGetMessage,
    XfrmPolicyDirection, XfrmPolicyModifyMessage, XfrmPolicyType, XfrmUserPolicyType,
};

/// A request to look up one xfrm policy. This is equivalent to the
/// `ip xfrm policy get` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicyLookupRequest {
    handle: Handle,
    message: XfrmPolicyDelGetMessage,
}

impl PolicyLookupRequest {
    pub(crate) fn new(
        handle: Handle,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<Self, Error> {
        let mut message = XfrmPolicyDelGetMessage::default();

        message.user_policy_id.selector =
            selector(src_addr, src_prefix_len, dst_addr, dst_prefix_len)?;

        Ok(PolicyLookupRequest { handle, message })
    }

    pub(crate) fn new_index(handle: Handle, index: u32) -> Self {
        let mut message = XfrmPolicyDelGetMessage::default();

        message.user_policy_id.index = index;

        PolicyLookupRequest { handle, message }
    }

    /// Set the policy direction (`in`, `out`, or `forward`).
    pub fn direction(mut self, direction: impl Into<XfrmPolicyDirection>) -> Self {
        self.message.user_policy_id.direction = direction.into();
        self
    }

    /// Set the policy type (`XFRMA_POLICY_TYPE`).
    pub fn ptype(mut self, ptype: impl Into<XfrmPolicyType>) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::PolicyType(_)),
            XfrmAttribute::PolicyType(XfrmUserPolicyType::new(ptype.into())),
        );
        self
    }
    /// Set the SELinux security context (`XFRMA_SEC_CTX`).
    ///
    /// Returns an error if the context is longer than 255 bytes.
    pub fn security_context(mut self, secctx: &[u8]) -> Result<Self, Error> {
        let secctx = security_context(secctx)?;
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::SecurityContext(_)),
            XfrmAttribute::SecurityContext(secctx),
        );
        Ok(self)
    }

    /// Manually change the policy index instead of letting the kernel choose one.
    /// Only certain values will work, and it depends on the direction.
    /// The kernel does a bitwise 'and' on the index with 7, and compares it with
    /// the direction ((index & 7) == dir). For example:
    ///   XFRM_POLICY_IN  (0) -- valid indexes are: 8, 16, 24, 32, 40...
    ///   XFRM_POLICY_OUT (1) -- valid indexes are: 1, 9, 17, 25, 33...
    ///   XFRM_POLICY_FWD (2) -- valid indexes are: 2, 10, 18, 26, 34...
    /// If this pattern is not followed, the kernel will return -EINVAL (Invalid argument).
    pub fn index(mut self, index: u32) -> Self {
        self.message.user_policy_id.index = index;
        self
    }
    /// Set the interface ID (`XFRMA_IF_ID`) the policy is bound to.
    pub fn ifid(mut self, ifid: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::IfId(_)),
            XfrmAttribute::IfId(ifid),
        );
        self
    }
    /// Set the mark and mask (`XFRMA_MARK`) used to identify the policy.
    ///
    /// The mask must cover the mark used when the policy was added, or the
    /// kernel may not match the policy.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }

    /// Set the IP protocol matched by the selector.
    pub fn selector_protocol(mut self, proto: impl Into<XfrmIpProtocol>) -> Self {
        self.message.user_policy_id.selector.protocol = proto.into();
        self
    }
    /// Set the selector source port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_src_port(self, port: u16) -> Self {
        self.selector_protocol_src_port_mask(port, u16::MAX)
    }
    /// Set the selector source port and source port mask.
    pub fn selector_protocol_src_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_policy_id.selector.sport = port;
        self.message.user_policy_id.selector.sport_mask = mask;
        self
    }
    /// Set the selector destination port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_dst_port(self, port: u16) -> Self {
        self.selector_protocol_dst_port_mask(port, u16::MAX)
    }
    /// Set the selector destination port and destination port mask.
    pub fn selector_protocol_dst_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_policy_id.selector.dport = port;
        self.message.user_policy_id.selector.dport_mask = mask;
        self
    }
    /// Set the selector ICMP type and its full mask.
    pub fn selector_protocol_type(mut self, proto_type: u8) -> Self {
        self.message.user_policy_id.selector.sport = proto_type as u16;
        self.message.user_policy_id.selector.sport_mask = u16::MAX;
        self
    }
    /// Set the selector ICMP code and its full mask.
    pub fn selector_protocol_code(mut self, proto_code: u8) -> Self {
        self.message.user_policy_id.selector.dport = proto_code as u16;
        self.message.user_policy_id.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the selector GRE key, split across the source and destination
    /// port fields with full masks.
    pub fn selector_protocol_gre_key(mut self, gre_key: u32) -> Self {
        self.message.user_policy_id.selector.sport = (gre_key >> 16) as u16;
        self.message.user_policy_id.selector.sport_mask = u16::MAX;
        self.message.user_policy_id.selector.dport = (gre_key & 0xffff) as u16;
        self.message.user_policy_id.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the interface index matched by the selector; zero matches any
    /// interface.
    pub fn selector_dev_id(mut self, id: u32) -> Self {
        self.message.user_policy_id.selector.ifindex = id as i32;
        self
    }

    /// Execute the lookup request.
    pub fn execute(self) -> impl Stream<Item = Result<XfrmPolicyModifyMessage, Error>> + Send {
        let PolicyLookupRequest { handle, message } = self;

        let req = request(message);

        // A successful policy lookup returns a NewPolicy response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg, XfrmMessage::NewPolicy))))
            }
            Err(e) => Either::Right(future::err::<XfrmPolicyModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyDelGetMessage {
        &mut self.message
    }
}

fn request(message: XfrmPolicyDelGetMessage) -> NetlinkMessage<XfrmMessage> {
    let mut req = NetlinkMessage::from(XfrmMessage::GetPolicy(message));
    req.header.flags = NLM_F_REQUEST;
    req
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
    use netlink_packet_xfrm::XfrmPolicyDelGetMessage;

    use super::request;

    #[test]
    fn lookup_does_not_set_dump() {
        let req = request(XfrmPolicyDelGetMessage::default());
        assert_eq!(req.header.flags, NLM_F_REQUEST);
        assert_eq!(req.header.flags & NLM_F_DUMP, 0);
    }
}
