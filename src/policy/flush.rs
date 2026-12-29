// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;

use crate::{replace_attribute, try_nl, Handle, XfrmError};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAttribute, XfrmMessage, XfrmPolicyFlushMessage, XfrmPolicyType, XfrmUserPolicyType,
};

/// A request to flush xfrm policies. This is equivalent to the `ip xfrm policy flush` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicyFlushRequest {
    handle: Handle,
    message: XfrmPolicyFlushMessage,
}

impl PolicyFlushRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmPolicyFlushMessage::default();

        PolicyFlushRequest { handle, message }
    }

    /// Set the policy type (`XFRMA_POLICY_TYPE`).
    ///
    /// Use `XFRM_POLICY_TYPE_MAIN` or `XFRM_POLICY_TYPE_SUB`. The kernel
    /// rejects `XFRM_POLICY_TYPE_ANY` with `EINVAL`.
    pub fn ptype(mut self, ptype: impl Into<XfrmPolicyType>) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::PolicyType(_)),
            XfrmAttribute::PolicyType(XfrmUserPolicyType::new(ptype.into())),
        );
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), XfrmError> {
        let PolicyFlushRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::FlushPolicy(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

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
    pub fn execute_noack(self) -> Result<(), XfrmError> {
        let PolicyFlushRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::FlushPolicy(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyFlushMessage {
        &mut self.message
    }
}
