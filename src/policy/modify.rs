// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;
use std::net::IpAddr;

use crate::{
    replace_attribute, security_context, selector, try_nl, validate_address_pair,
    validate_state_protocol, Error, Handle,
};
use netlink_packet_core::{
    NetlinkMessage, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_xfrm::{
    XfrmAttribute, XfrmIpProtocol, XfrmMark, XfrmMessage, XfrmMode, XfrmPolicyAction,
    XfrmPolicyDirection, XfrmPolicyFlags, XfrmPolicyModifyMessage, XfrmPolicyType,
    XfrmStateProtocol, XfrmUserPolicyType, XfrmUserTemplate,
};

/// A request to add or update xfrm policies. This is equivalent to the `ip xfrm policy add|update` commands.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicyModifyRequest {
    handle: Handle,
    message: XfrmPolicyModifyMessage,
    update: bool,
}

impl PolicyModifyRequest {
    pub(crate) fn new(
        handle: Handle,
        update: bool,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<Self, Error> {
        let mut message = XfrmPolicyModifyMessage::default();

        message.user_policy_info.selector =
            selector(src_addr, src_prefix_len, dst_addr, dst_prefix_len)?;

        Ok(PolicyModifyRequest {
            handle,
            message,
            update,
        })
    }

    /// Set the policy direction (`in`, `out`, or `forward`).
    pub fn direction(mut self, direction: impl Into<XfrmPolicyDirection>) -> Self {
        self.message.user_policy_info.direction = direction.into();
        self
    }

    /// Set the policy action (`allow` or `block`).
    pub fn action(mut self, action: impl Into<XfrmPolicyAction>) -> Self {
        self.message.user_policy_info.action = action.into();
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
        self.message.user_policy_info.index = index;
        self
    }
    /// Set the policy priority.
    pub fn priority(mut self, priority: u32) -> Self {
        self.message.user_policy_info.priority = priority;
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
    /// Set the policy flags (`XfrmPolicyFlags`).
    pub fn flags(mut self, flags: XfrmPolicyFlags) -> Self {
        self.message.user_policy_info.flags = flags;
        self
    }
    /// Set the mark and mask (`XFRMA_MARK`) matched by the policy.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }
    /// Set the soft and hard add lifetime limits in seconds.
    pub fn time_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_policy_info
            .lifetime_cfg
            .soft_add_expires_seconds = soft;
        self.message
            .user_policy_info
            .lifetime_cfg
            .hard_add_expires_seconds = hard;
        self
    }
    /// Set the soft and hard use lifetime limits in seconds.
    pub fn time_use_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_policy_info
            .lifetime_cfg
            .soft_use_expires_seconds = soft;
        self.message
            .user_policy_info
            .lifetime_cfg
            .hard_use_expires_seconds = hard;
        self
    }
    /// Set the soft and hard byte limits.
    pub fn byte_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_policy_info.lifetime_cfg.soft_byte_limit = soft;
        self.message.user_policy_info.lifetime_cfg.hard_byte_limit = hard;
        self
    }
    /// Set the soft and hard packet limits.
    pub fn packet_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_policy_info.lifetime_cfg.soft_packet_limit = soft;
        self.message.user_policy_info.lifetime_cfg.hard_packet_limit = hard;
        self
    }

    /// Set the IP protocol matched by the selector.
    pub fn selector_protocol(mut self, proto: impl Into<XfrmIpProtocol>) -> Self {
        self.message.user_policy_info.selector.protocol = proto.into();
        self
    }
    /// Set the selector source port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_src_port(self, port: u16) -> Self {
        self.selector_protocol_src_port_mask(port, u16::MAX)
    }
    /// Set the selector source port and source port mask.
    pub fn selector_protocol_src_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_policy_info.selector.sport = port;
        self.message.user_policy_info.selector.sport_mask = mask;
        self
    }
    /// Set the selector destination port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_dst_port(self, port: u16) -> Self {
        self.selector_protocol_dst_port_mask(port, u16::MAX)
    }
    /// Set the selector destination port and destination port mask.
    pub fn selector_protocol_dst_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_policy_info.selector.dport = port;
        self.message.user_policy_info.selector.dport_mask = mask;
        self
    }
    /// Set the selector ICMP type and its full mask.
    pub fn selector_protocol_type(mut self, proto_type: u8) -> Self {
        self.message.user_policy_info.selector.sport = proto_type as u16;
        self.message.user_policy_info.selector.sport_mask = u16::MAX;
        self
    }
    /// Set the selector ICMP code and its full mask.
    pub fn selector_protocol_code(mut self, proto_code: u8) -> Self {
        self.message.user_policy_info.selector.dport = proto_code as u16;
        self.message.user_policy_info.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the selector GRE key, split across the source and destination
    /// port fields with full masks.
    pub fn selector_protocol_gre_key(mut self, gre_key: u32) -> Self {
        self.message.user_policy_info.selector.sport = (gre_key >> 16) as u16;
        self.message.user_policy_info.selector.sport_mask = u16::MAX;
        self.message.user_policy_info.selector.dport = (gre_key & 0xffff) as u16;
        self.message.user_policy_info.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the interface index matched by the selector; zero matches any
    /// interface.
    pub fn selector_dev_id(mut self, id: u32) -> Self {
        self.message.user_policy_info.selector.ifindex = id as i32;
        self
    }

    /// Append a template, grouping all templates in one XFRMA_TMPL
    /// attribute as the kernel expects.
    ///
    /// [`Self::add_state_template`] covers the common case without building a
    /// [`XfrmUserTemplate`].
    pub fn add_template(mut self, template: XfrmUserTemplate) -> Self {
        for attr in &mut self.message.attributes {
            if let XfrmAttribute::Template(templates) = attr {
                templates.push(template);
                return self;
            }
        }
        self.message
            .attributes
            .push(XfrmAttribute::Template(vec![template]));
        self
    }

    /// Append a template that requires a state with the given addresses,
    /// protocol, mode, and request ID (`reqid`).
    ///
    /// In transport mode the kernel looks for a state with the addresses of
    /// the packet instead, so both addresses can be left unspecified. Use
    /// [`Self::add_template`] to set an SPI or to make the template optional.
    ///
    /// Returns an error if the addresses use different families or the
    /// protocol is [`XfrmStateProtocol::Unspec`].
    pub fn add_state_template(
        self,
        src_addr: impl Into<IpAddr>,
        dst_addr: impl Into<IpAddr>,
        protocol: impl Into<XfrmStateProtocol>,
        mode: impl Into<XfrmMode>,
        reqid: u32,
    ) -> Result<Self, Error> {
        let src_addr = src_addr.into();
        let dst_addr = dst_addr.into();
        validate_address_pair(src_addr, dst_addr)?;
        let protocol = validate_state_protocol(protocol.into())?;

        Ok(self.add_template(
            XfrmUserTemplate::default()
                .with_source(src_addr)
                .with_destination(dst_addr)
                .with_protocol(protocol)
                .with_mode(mode.into())
                .with_reqid(reqid),
        ))
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let PolicyModifyRequest {
            handle,
            message,
            update,
        } = self;

        let req = request(message, update, true);

        let mut response = handle.request(req)?;

        while let Some(message) = response.next().await {
            try_nl!(message);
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
        let PolicyModifyRequest {
            handle,
            message,
            update,
        } = self;

        let req = request(message, update, false);

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyModifyMessage {
        &mut self.message
    }
}

fn request(
    message: XfrmPolicyModifyMessage,
    update: bool,
    ack: bool,
) -> NetlinkMessage<XfrmMessage> {
    let mut req = if update {
        NetlinkMessage::from(XfrmMessage::UpdatePolicy(message))
    } else {
        NetlinkMessage::from(XfrmMessage::NewPolicy(message))
    };
    let mut flags = if update {
        NLM_F_REQUEST | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL
    };
    if ack {
        flags |= NLM_F_ACK;
    }
    req.header.flags = flags;
    req
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    };
    use netlink_packet_xfrm::{XfrmMessage, XfrmPolicyModifyMessage};

    use super::request;

    #[test]
    fn add_and_update_requests_set_expected_flags() {
        let add = request(XfrmPolicyModifyMessage::default(), false, true);
        let (header, payload) = add.into_parts();
        assert_eq!(
            header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert!(matches!(
            payload,
            NetlinkPayload::InnerMessage(XfrmMessage::NewPolicy(_))
        ));

        let update = request(XfrmPolicyModifyMessage::default(), true, true);
        let (header, payload) = update.into_parts();
        assert_eq!(header.flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE);
        assert!(matches!(
            payload,
            NetlinkPayload::InnerMessage(XfrmMessage::UpdatePolicy(_))
        ));
    }

    #[test]
    fn noack_requests_keep_create_and_replace_flags() {
        let add = request(XfrmPolicyModifyMessage::default(), false, false);
        assert_eq!(add.header.flags, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL);

        let update = request(XfrmPolicyModifyMessage::default(), true, false);
        assert_eq!(update.header.flags, NLM_F_REQUEST | NLM_F_REPLACE);
    }
}
