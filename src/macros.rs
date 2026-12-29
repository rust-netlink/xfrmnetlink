// SPDX-License-Identifier: MIT

/// Unwrap a successful `XFRM_MSG_NEWSA` / `XFRM_MSG_NEWPOLICY` or similar
/// inner message from a response stream item.
#[macro_export]
macro_rules! try_xfrmnl {
    ($msg: expr, $message_type:path) => {{
        use $crate::packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR};
        use $crate::packet_xfrm::XfrmMessage;
        use $crate::XfrmError;

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        if header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(XfrmError::incomplete_dump());
        }
        match payload {
            NetlinkPayload::InnerMessage($message_type(msg)) => msg,
            NetlinkPayload::Error(err) => return Err(XfrmError::from_netlink_error(err)),
            NetlinkPayload::Overrun(_) => return Err(XfrmError::incomplete_dump()),
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(XfrmError::netlink_dump_error(code));
                    }
                }
                return Err(XfrmError::unexpected_message(NetlinkMessage::new(
                    header,
                    NetlinkPayload::Done(done),
                )));
            }
            payload => {
                return Err(XfrmError::unexpected_message(NetlinkMessage::new(
                    header, payload,
                )))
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
        use $crate::XfrmError;

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::Error(err) if err.is_ack() => {}
            NetlinkPayload::Error(err) => return Err(XfrmError::from_netlink_error(err)),
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(XfrmError::netlink_dump_error(code));
                    }
                }
            }
            NetlinkPayload::Noop => {}
            NetlinkPayload::Overrun(_) => return Err(XfrmError::incomplete_dump()),
            payload => {
                return Err(XfrmError::unexpected_message(NetlinkMessage::new(
                    header, payload,
                )))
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

    use crate::{ErrorKind, XfrmError};

    fn unwrap_new_sa(
        msg: Result<NetlinkMessage<XfrmMessage>, XfrmError>,
    ) -> Result<XfrmStateModifyMessage, XfrmError> {
        Ok(try_xfrmnl!(msg, XfrmMessage::NewSa))
    }

    fn check_ack(msg: Result<NetlinkMessage<XfrmMessage>, XfrmError>) -> Result<(), XfrmError> {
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
        let error = unwrap_new_sa(Err(XfrmError::request_failed())).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::RequestFailed);
    }

    #[test]
    fn try_xfrmnl_maps_error_and_failed_done() {
        let err = ErrorMessage::new(-22, Vec::new(), Vec::new());
        let error = unwrap_new_sa(Ok(message(NetlinkPayload::Error(err)))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        let error =
            unwrap_new_sa(Ok(message(NetlinkPayload::Done(DoneMessage::new(-19))))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        assert_eq!(error.raw_os_error(), Some(19));
    }

    #[test]
    fn try_xfrmnl_rejects_unexpected_message() {
        let error = unwrap_new_sa(Ok(message(NetlinkPayload::Noop))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Bug);
    }

    #[test]
    fn try_xfrmnl_reports_interrupted_and_overrun_replies() {
        let state = XfrmStateModifyMessage::default();
        let mut interrupted = message(NetlinkPayload::InnerMessage(XfrmMessage::NewSa(state)));
        interrupted.header.flags |= NLM_F_DUMP_INTR;
        let error = unwrap_new_sa(Ok(interrupted)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IncompleteDump);
        let error = unwrap_new_sa(Ok(message(NetlinkPayload::Overrun(vec![1])))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IncompleteDump);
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
        let error = check_ack(Ok(message(NetlinkPayload::Error(err)))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        let error =
            check_ack(Ok(message(NetlinkPayload::Done(DoneMessage::new(-19))))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        assert_eq!(error.raw_os_error(), Some(19));
        let error = check_ack(Ok(message(NetlinkPayload::Overrun(vec![1])))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IncompleteDump);
    }
}
