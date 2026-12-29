// SPDX-License-Identifier: MIT

use futures::{
    future,
    stream::{Stream, StreamExt},
};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR};
use netlink_packet_xfrm::XfrmMessage;

use crate::XfrmError;

/// Check response headers and protocol termination messages.
///
/// Every reply header is checked for `NLM_F_DUMP_INTR`, including
/// `NLMSG_DONE`, because the kernel may set the flag only on the final
/// message. Overrun replies become [`XfrmError::incomplete_dump`] and successful
/// `NLMSG_DONE` terminators are consumed so request streams keep ending when
/// a dump completes.
pub(crate) fn normalize_response_stream<S>(
    stream: S,
) -> impl Stream<Item = Result<NetlinkMessage<XfrmMessage>, XfrmError>> + Send
where
    S: Stream<Item = Result<NetlinkMessage<XfrmMessage>, XfrmError>> + Send,
{
    stream.filter_map(|reply| {
        let item = match reply {
            Err(err) => Some(Err(err)),
            Ok(message) => {
                let (header, payload) = message.into_parts();
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    Some(Err(XfrmError::incomplete_dump()))
                } else if matches!(
                    &payload,
                    NetlinkPayload::Done(done)
                        if done.code.is_none_or(|code| code == 0)
                ) {
                    None
                } else if matches!(&payload, NetlinkPayload::Overrun(_)) {
                    Some(Err(XfrmError::incomplete_dump()))
                } else {
                    Some(Ok(NetlinkMessage::new(header, payload)))
                }
            }
        };
        future::ready(item)
    })
}

#[cfg(test)]
mod tests {
    use futures::stream::{self, StreamExt};
    use netlink_packet_core::{
        DoneMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR,
    };
    use netlink_packet_xfrm::{XfrmMessage, XfrmStateModifyMessage};

    use super::normalize_response_stream;
    use crate::{ErrorKind, XfrmError};

    type NetlinkMsg = NetlinkMessage<XfrmMessage>;

    fn inner_message() -> NetlinkMsg {
        NetlinkMessage::from(XfrmMessage::NewSa(XfrmStateModifyMessage::default()))
    }

    fn done_message(code: Option<i32>) -> NetlinkMsg {
        let done = match code {
            Some(code) => DoneMessage::new(code),
            None => DoneMessage::empty(),
        };
        NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Done(done))
    }

    async fn normalize_replies(replies: Vec<NetlinkMsg>) -> Vec<Result<NetlinkMsg, XfrmError>> {
        let replies: Vec<Result<NetlinkMsg, XfrmError>> = replies.into_iter().map(Ok).collect();
        normalize_response_stream(stream::iter(replies))
            .collect()
            .await
    }

    #[tokio::test]
    async fn data_replies_are_yielded_and_successful_done_is_skipped() {
        let replies = normalize_replies(vec![
            inner_message(),
            done_message(Some(0)),
            done_message(None),
        ])
        .await;

        assert_eq!(replies.len(), 1);
        assert!(replies[0].is_ok());
    }

    #[tokio::test]
    async fn interrupted_data_reply_is_reported() {
        let mut reply = inner_message();
        reply.header.flags |= NLM_F_DUMP_INTR;

        let replies = normalize_replies(vec![reply]).await;

        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].as_ref().unwrap_err().kind(),
            ErrorKind::IncompleteDump
        );
    }

    #[tokio::test]
    async fn interrupted_done_is_reported_after_data() {
        let mut done = done_message(Some(0));
        done.header.flags |= NLM_F_DUMP_INTR;

        let replies = normalize_replies(vec![inner_message(), done]).await;

        assert_eq!(replies.len(), 2);
        assert!(replies[0].is_ok());
        assert_eq!(
            replies[1].as_ref().unwrap_err().kind(),
            ErrorKind::IncompleteDump
        );
    }

    #[tokio::test]
    async fn failed_done_is_forwarded() {
        let replies = normalize_replies(vec![done_message(Some(-19))]).await;

        assert_eq!(replies.len(), 1);
        assert!(matches!(
            &replies[0],
            Ok(message) if matches!(&message.payload, NetlinkPayload::Done(done) if done.code == Some(-19))
        ));
    }

    #[tokio::test]
    async fn overrun_is_reported_as_incomplete_dump() {
        let reply = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        );

        let replies = normalize_replies(vec![reply]).await;

        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].as_ref().unwrap_err().kind(),
            ErrorKind::IncompleteDump
        );
    }
}
