// SPDX-License-Identifier: MIT

use futures::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_xfrm::{XfrmGetDumpMessage, XfrmMessage, XfrmPolicyModifyMessage};

use crate::{try_xfrmnl, Handle, XfrmError};

/// A request to dump xfrm policies. This is equivalent to the
/// `ip xfrm policy list` command.
///
/// The kernel does not apply selectors to policy dump requests. Filter the
/// returned policy messages in the caller when a filtered list is needed.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct PolicyDumpRequest {
    handle: Handle,
    message: XfrmGetDumpMessage,
}

impl PolicyDumpRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        PolicyDumpRequest {
            handle,
            message: XfrmGetDumpMessage::default(),
        }
    }

    /// Return a mutable reference to the dump request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmGetDumpMessage {
        &mut self.message
    }

    /// Execute the dump request.
    pub fn execute(self) -> impl Stream<Item = Result<XfrmPolicyModifyMessage, XfrmError>> + Send {
        let PolicyDumpRequest { handle, message } = self;

        let req = request(message);

        match handle.request(req) {
            Ok(response) => {
                Either::Left(response.map(move |msg| Ok(try_xfrmnl!(msg, XfrmMessage::NewPolicy))))
            }
            Err(e) => {
                Either::Right(future::err::<XfrmPolicyModifyMessage, XfrmError>(e).into_stream())
            }
        }
    }
}

fn request(message: XfrmGetDumpMessage) -> NetlinkMessage<XfrmMessage> {
    let mut req = NetlinkMessage::from(XfrmMessage::GetDumpPolicy(message));
    req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    req
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
    use netlink_packet_xfrm::XfrmGetDumpMessage;

    use super::request;

    #[test]
    fn dump_sets_request_and_dump_flags() {
        let req = request(XfrmGetDumpMessage::default());
        assert_eq!(req.header.flags, NLM_F_REQUEST | NLM_F_DUMP);
    }
}
