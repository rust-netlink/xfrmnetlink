// SPDX-License-Identifier: MIT

//use futures::stream::StreamExt;
use futures::{
    future::{self, Either},
    stream::{StreamExt, TryStream},
    FutureExt,
};
use std::net::IpAddr;

use crate::{security_context, try_xfrmnl, Error, Handle};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAttribute, XfrmGetDumpMessage, XfrmIpProtocol, XfrmMark, XfrmMessage,
    XfrmPolicyDelGetMessage, XfrmPolicyDirection, XfrmPolicyModifyMessage, XfrmPolicyType,
    XfrmSelector, XfrmUserPolicyType,
};

/// A request to get xfrm policies. This is equivalent to the `ip xfrm policy get` command.
#[non_exhaustive]
pub struct PolicyGetRequest {
    handle: Handle,
    message: XfrmPolicyDelGetMessage,
    dump: bool,
}

impl PolicyGetRequest {
    pub(crate) fn new(
        handle: Handle,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Self {
        let mut message = XfrmPolicyDelGetMessage::default();

        message.user_policy_id.selector = XfrmSelector::default()
            .with_source_prefix(src_addr, src_prefix_len)
            .with_destination_prefix(dst_addr, dst_prefix_len);

        PolicyGetRequest {
            handle,
            message,
            dump: false,
        }
    }

    pub(crate) fn new_index(handle: Handle, index: u32) -> Self {
        let mut message = XfrmPolicyDelGetMessage::default();

        message.user_policy_id.index = index;

        PolicyGetRequest {
            handle,
            message,
            dump: false,
        }
    }

    pub(crate) fn new_dump(handle: Handle) -> Self {
        let message = XfrmPolicyDelGetMessage::default();

        PolicyGetRequest {
            handle,
            message,
            dump: true,
        }
    }

    pub fn direction(mut self, direction: impl Into<XfrmPolicyDirection>) -> Self {
        self.message.user_policy_id.direction = direction.into();
        self
    }

    pub fn ptype(mut self, ptype: impl Into<XfrmPolicyType>) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::PolicyType(XfrmUserPolicyType::new(
                ptype.into(),
            )));
        self
    }
    pub fn security_context(mut self, secctx: &[u8]) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::SecurityContext(security_context(secctx)));
        self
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
    pub fn ifid(mut self, ifid: u32) -> Self {
        self.message.attributes.push(XfrmAttribute::IfId(ifid));
        self
    }
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, mask)));
        self
    }

    pub fn selector_protocol(mut self, proto: impl Into<XfrmIpProtocol>) -> Self {
        self.message.user_policy_id.selector.protocol = proto.into();
        self
    }
    pub fn selector_protocol_src_port(mut self, port: u16) -> Self {
        self.message.user_policy_id.selector.sport = port;
        self.message.user_policy_id.selector.sport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_dst_port(mut self, port: u16) -> Self {
        self.message.user_policy_id.selector.dport = port;
        self.message.user_policy_id.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_type(mut self, proto_type: u8) -> Self {
        self.message.user_policy_id.selector.sport = proto_type as u16;
        self.message.user_policy_id.selector.sport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_code(mut self, proto_code: u8) -> Self {
        self.message.user_policy_id.selector.dport = proto_code as u16;
        self.message.user_policy_id.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_gre_key(mut self, gre_key: u32) -> Self {
        self.message.user_policy_id.selector.sport = (gre_key >> 16) as u16;
        self.message.user_policy_id.selector.sport_mask = u16::MAX;
        self.message.user_policy_id.selector.dport = (gre_key & 0xffff) as u16;
        self.message.user_policy_id.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_dev_id(mut self, id: u32) -> Self {
        self.message.user_policy_id.selector.ifindex = id as i32;
        self
    }

    /// Execute the request
    pub fn execute(self) -> impl TryStream<Ok = XfrmPolicyModifyMessage, Error = Error> {
        let PolicyGetRequest {
            mut handle,
            message,
            dump,
        } = self;

        let mut req = if dump {
            NetlinkMessage::from(XfrmMessage::GetDumpPolicy(XfrmGetDumpMessage::default()))
        } else {
            NetlinkMessage::from(XfrmMessage::GetPolicy(message))
        };

        if dump {
            req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        } else {
            req.header.flags = NLM_F_REQUEST;
        }

        // A successful policy Get request returns with a NewPolicy response.
        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg?, XfrmMessage::NewPolicy))))
            }
            Err(e) => Either::Right(future::err::<XfrmPolicyModifyMessage, Error>(e).into_stream()),
        }
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyDelGetMessage {
        &mut self.message
    }
}
