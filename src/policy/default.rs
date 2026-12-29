// SPDX-License-Identifier: MIT

use crate::{try_nl, try_xfrmnl, Handle, XfrmError};
use futures::stream::StreamExt;
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{XfrmMessage, XfrmPolicyDefaultAction, XfrmPolicyDefaultMessage};

/// A request to get the default xfrm action for input, output, forward policies. This is equivalent to the `ip xfrm policy getdefault` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicyGetDefaultRequest {
    handle: Handle,
    message: XfrmPolicyDefaultMessage,
}

impl PolicyGetDefaultRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmPolicyDefaultMessage::default();

        PolicyGetDefaultRequest { handle, message }
    }

    /// Execute the request
    pub async fn execute(self) -> Result<XfrmPolicyDefaultMessage, XfrmError> {
        let PolicyGetDefaultRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetPolicyDefault(message));

        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        if let Some(msg) = response.next().await {
            return Ok(try_xfrmnl!(msg, XfrmMessage::GetPolicyDefault));
        }
        Err(XfrmError::request_failed())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyDefaultMessage {
        &mut self.message
    }
}

/// A request to set the default xfrm action for input, output, forward policies. This is equivalent to the `ip xfrm policy setdefault` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicySetDefaultRequest {
    handle: Handle,
    message: XfrmPolicyDefaultMessage,
}

impl PolicySetDefaultRequest {
    pub(crate) fn new(
        handle: Handle,
        in_act: impl Into<XfrmPolicyDefaultAction>,
        fwd_act: impl Into<XfrmPolicyDefaultAction>,
        out_act: impl Into<XfrmPolicyDefaultAction>,
    ) -> Self {
        let mut message = XfrmPolicyDefaultMessage::default();

        message.user_policy.input = in_act.into();
        message.user_policy.forward = fwd_act.into();
        message.user_policy.output = out_act.into();

        PolicySetDefaultRequest { handle, message }
    }

    /// Execute the request
    pub async fn execute(self) -> Result<(), XfrmError> {
        let PolicySetDefaultRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::SetPolicyDefault(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        while let Some(msg) = response.next().await {
            try_nl!(msg);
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
        let PolicySetDefaultRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::SetPolicyDefault(message));
        req.header.flags = NLM_F_REQUEST;

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmPolicyDefaultMessage {
        &mut self.message
    }
}
