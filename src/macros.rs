// SPDX-License-Identifier: MIT

/// Unwrap a successful `XFRM_MSG_NEWSA` / `XFRM_MSG_NEWPOLICY` or similar
/// inner message from a response stream item.
#[macro_export]
macro_rules! try_xfrmnl {
    ($msg: expr, $message_type:path) => {{
        use $crate::packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR};
        use $crate::packet_xfrm::XfrmMessage;
        use $crate::Error;

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        if header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(Error::IncompleteDump);
        }
        match payload {
            NetlinkPayload::InnerMessage($message_type(msg)) => msg,
            NetlinkPayload::Error(err) => return Err(Error::NetlinkError(err)),
            NetlinkPayload::Overrun(_) => return Err(Error::IncompleteDump),
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(Error::NetlinkDumpError(code));
                    }
                }
                return Err(Error::UnexpectedMessage(Box::new(NetlinkMessage::new(
                    header,
                    NetlinkPayload::Done(done),
                ))));
            }
            payload => {
                return Err(Error::UnexpectedMessage(Box::new(NetlinkMessage::new(
                    header, payload,
                ))))
            }
        }
    }};
}

/// Check a response item from a request that only expects an ACK.
///
/// Successful ACK, `Done` and `Noop` messages are ignored. Netlink errors,
/// failed dumps, overruns and unexpected inner messages are returned as
/// errors.
#[macro_export]
macro_rules! try_nl {
    ($msg: expr) => {{
        use $crate::packet_core::{NetlinkMessage, NetlinkPayload};
        use $crate::Error;

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::Error(err) if err.is_ack() => {}
            NetlinkPayload::Error(err) => return Err(Error::NetlinkError(err)),
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(Error::NetlinkDumpError(code));
                    }
                }
            }
            NetlinkPayload::Noop => {}
            NetlinkPayload::Overrun(_) => return Err(Error::IncompleteDump),
            payload => {
                return Err(Error::UnexpectedMessage(Box::new(NetlinkMessage::new(
                    header, payload,
                ))))
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR,
    };
    use netlink_packet_xfrm::{XfrmMessage, XfrmStateModifyMessage};

    use crate::Error;

    fn unwrap_new_sa(
        msg: Result<NetlinkMessage<XfrmMessage>, Error>,
    ) -> Result<XfrmStateModifyMessage, Error> {
        Ok(try_xfrmnl!(msg, XfrmMessage::NewSa))
    }

    fn check_ack(msg: Result<NetlinkMessage<XfrmMessage>, Error>) -> Result<(), Error> {
        try_nl!(msg);
        Ok(())
    }

    fn message(payload: NetlinkPayload<XfrmMessage>) -> NetlinkMessage<XfrmMessage> {
        NetlinkMessage::new(NetlinkHeader::default(), payload)
    }

    #[test]
    fn try_xfrmnl_unwraps_expected_message() {
        let state = XfrmStateModifyMessage::default();
        let got = unwrap_new_sa(Ok(message(NetlinkPayload::InnerMessage(
            XfrmMessage::NewSa(state.clone()),
        ))))
        .unwrap();
        assert_eq!(got, state);
    }

    #[test]
    fn try_xfrmnl_propagates_stream_error() {
        assert!(matches!(
            unwrap_new_sa(Err(Error::RequestFailed)),
            Err(Error::RequestFailed)
        ));
    }

    #[test]
    fn try_xfrmnl_maps_error_and_failed_done() {
        let err = ErrorMessage::new(-22, Vec::new(), Vec::new());
        assert!(matches!(
            unwrap_new_sa(Ok(message(NetlinkPayload::Error(err)))),
            Err(Error::NetlinkError(_))
        ));
        assert!(matches!(
            unwrap_new_sa(Ok(message(NetlinkPayload::Done(DoneMessage::new(-19))))),
            Err(Error::NetlinkDumpError(-19))
        ));
    }

    #[test]
    fn try_xfrmnl_rejects_unexpected_message() {
        assert!(matches!(
            unwrap_new_sa(Ok(message(NetlinkPayload::Noop))),
            Err(Error::UnexpectedMessage(_))
        ));
    }

    #[test]
    fn try_xfrmnl_reports_interrupted_and_overrun_replies() {
        let state = XfrmStateModifyMessage::default();
        let mut interrupted = message(NetlinkPayload::InnerMessage(XfrmMessage::NewSa(state)));
        interrupted.header.flags |= NLM_F_DUMP_INTR;
        assert!(matches!(
            unwrap_new_sa(Ok(interrupted)),
            Err(Error::IncompleteDump)
        ));
        assert!(matches!(
            unwrap_new_sa(Ok(message(NetlinkPayload::Overrun(vec![1])))),
            Err(Error::IncompleteDump)
        ));
    }

    #[test]
    fn try_nl_accepts_successful_ack_done_and_noop() {
        let mut ack = ErrorMessage::default();
        ack.code = 0;
        check_ack(Ok(message(NetlinkPayload::Error(ack)))).unwrap();
        check_ack(Ok(message(NetlinkPayload::Done(DoneMessage::new(0))))).unwrap();
        check_ack(Ok(message(NetlinkPayload::Noop))).unwrap();
    }

    #[test]
    fn try_nl_rejects_errors_failed_done_and_overrun() {
        let err = ErrorMessage::new(-22, Vec::new(), Vec::new());
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Error(err)))),
            Err(Error::NetlinkError(_))
        ));
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Done(DoneMessage::new(-19))))),
            Err(Error::NetlinkDumpError(-19))
        ));
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Overrun(vec![1])))),
            Err(Error::IncompleteDump)
        ));
    }
}
