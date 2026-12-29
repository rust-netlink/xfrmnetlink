// SPDX-License-Identifier: MIT

#![cfg(all(
    target_os = "linux",
    any(feature = "tokio_socket", feature = "async_io_socket")
))]

use std::{
    collections::VecDeque,
    convert::TryInto,
    io,
    sync::Mutex,
    task::{Context, Poll},
};

use futures::StreamExt;
use xfrmnetlink::{
    packet_core::{
        DoneMessage, Emitable, NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP_INTR,
        NLM_F_MULTIPART,
    },
    packet_xfrm::{XfrmMessage, XfrmPolicyModifyMessage, XfrmStateModifyMessage},
    sys::{AsyncSocket, Socket, SocketAddr},
    ErrorKind, XfrmError,
};

type NetlinkMsg = NetlinkMessage<XfrmMessage>;

struct FakeSocket {
    inner: Socket,
    replies: Mutex<Vec<NetlinkMsg>>,
    incoming: Mutex<VecDeque<Vec<u8>>>,
}

impl FakeSocket {
    fn new(replies: Vec<NetlinkMsg>) -> Self {
        Self {
            inner: Socket::new(0).unwrap(),
            replies: Mutex::new(replies),
            incoming: Mutex::default(),
        }
    }
}

impl AsyncSocket for FakeSocket {
    fn socket_ref(&self) -> &Socket {
        &self.inner
    }

    fn from_socket(socket: Socket) -> io::Result<Self> {
        Ok(Self {
            inner: socket,
            replies: Mutex::default(),
            incoming: Mutex::default(),
        })
    }

    fn poll_send(&self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        _addr: &SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let sequence = u32::from_ne_bytes(buf[8..12].try_into().unwrap());
        for mut reply in self.replies.lock().unwrap().drain(..) {
            reply.header.sequence_number = sequence;
            let mut datagram = Vec::new();
            reply.emit(&mut datagram).unwrap();
            self.incoming.lock().unwrap().push_back(datagram);
        }
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_recv(&self, _cx: &mut Context<'_>, _buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_recv_from(
        &self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let Some(datagram) = self.incoming.lock().unwrap().pop_front() else {
            return Poll::Pending;
        };
        buf[..datagram.len()].copy_from_slice(&datagram);
        Poll::Ready(Ok((datagram.len(), SocketAddr::new(0, 0))))
    }

    fn poll_recv_from_full(
        &self,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        Poll::Pending
    }
}

fn inner_state_message() -> NetlinkMsg {
    let mut message = NetlinkMessage::from(XfrmMessage::NewSa(XfrmStateModifyMessage::default()));
    message.header.flags = NLM_F_MULTIPART;
    message
}

fn inner_policy_message() -> NetlinkMsg {
    let mut message =
        NetlinkMessage::from(XfrmMessage::NewPolicy(XfrmPolicyModifyMessage::default()));
    message.header.flags = NLM_F_MULTIPART;
    message
}

fn done_message() -> NetlinkMsg {
    let mut message = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Done(DoneMessage::empty()),
    );
    message.header.flags = NLM_F_MULTIPART;
    message
}

async fn state_dump(replies: Vec<NetlinkMsg>) -> Vec<Result<XfrmStateModifyMessage, XfrmError>> {
    let (connection, handle, _messages) = xfrmnetlink::from_socket(FakeSocket::new(replies));
    tokio::spawn(connection);
    handle.state().dump().execute().collect().await
}

async fn policy_dump(replies: Vec<NetlinkMsg>) -> Vec<Result<XfrmPolicyModifyMessage, XfrmError>> {
    let (connection, handle, _messages) = xfrmnetlink::from_socket(FakeSocket::new(replies));
    tokio::spawn(connection);
    handle.policy().dump().execute().collect().await
}

#[tokio::test]
async fn state_dump_yields_data_and_consumes_done() {
    let replies = state_dump(vec![inner_state_message(), done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(replies[0].is_ok());
}

#[tokio::test]
async fn state_dump_reports_interrupted_done_after_data_reply() {
    let mut done = done_message();
    done.header.flags |= NLM_F_DUMP_INTR;

    let replies = state_dump(vec![inner_state_message(), done]).await;

    assert_eq!(replies.len(), 2);
    assert!(replies[0].is_ok());
    assert_eq!(
        replies[1].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}

#[tokio::test]
async fn state_dump_reports_interrupted_data_reply() {
    let mut data = inner_state_message();
    data.header.flags |= NLM_F_DUMP_INTR;

    let replies = state_dump(vec![data, done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}

#[tokio::test]
async fn state_dump_reports_overrun() {
    let overrun = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Overrun(Vec::new()),
    );

    let replies = state_dump(vec![overrun]).await;

    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}

#[tokio::test]
async fn policy_dump_yields_data_and_consumes_done() {
    let replies = policy_dump(vec![inner_policy_message(), done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(replies[0].is_ok());
}

#[tokio::test]
async fn policy_dump_reports_interrupted_done_after_data_reply() {
    let mut done = done_message();
    done.header.flags |= NLM_F_DUMP_INTR;

    let replies = policy_dump(vec![inner_policy_message(), done]).await;

    assert_eq!(replies.len(), 2);
    assert!(replies[0].is_ok());
    assert_eq!(
        replies[1].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}

#[tokio::test]
async fn policy_dump_reports_interrupted_data_reply() {
    let mut data = inner_policy_message();
    data.header.flags |= NLM_F_DUMP_INTR;

    let replies = policy_dump(vec![data, done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}

#[tokio::test]
async fn policy_dump_reports_overrun() {
    let overrun = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Overrun(Vec::new()),
    );

    let replies = policy_dump(vec![overrun]).await;

    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].as_ref().unwrap_err().kind(),
        ErrorKind::IncompleteDump
    );
}
