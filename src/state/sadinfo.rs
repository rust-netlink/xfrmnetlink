// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;

use crate::{try_xfrmnl, Handle, XfrmError};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmGetSadInfoMessage, XfrmInfoFlags, XfrmMessage, XfrmNewSadInfoMessage,
};

/// A request to get xfrm state statistics. This is equivalent to the `ip xfrm state count` command.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateGetSadInfoRequest {
    handle: Handle,
    message: XfrmGetSadInfoMessage,
}

impl StateGetSadInfoRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        let message = XfrmGetSadInfoMessage::new(XfrmInfoFlags::All);

        StateGetSadInfoRequest { handle, message }
    }

    /// Execute the request
    pub async fn execute(self) -> Result<XfrmNewSadInfoMessage, XfrmError> {
        let StateGetSadInfoRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(XfrmMessage::GetSadInfo(message));

        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        if let Some(msg) = response.next().await {
            return Ok(try_xfrmnl!(msg, XfrmMessage::NewSadInfo));
        }
        Err(XfrmError::request_failed())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmGetSadInfoMessage {
        &mut self.message
    }
}
