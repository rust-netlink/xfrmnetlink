// SPDX-License-Identifier: MIT

use std::{fmt, io};

use netlink_packet_core::{EncodeError, EncodeErrorKind, ErrorMessage, NetlinkMessage};
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::NetlinkProtoError;

/// Kind of an [`XfrmError`].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An internal invariant was violated.
    Bug,
    /// The kernel returned a netlink error message.
    NetlinkError,
    /// A request failed before a netlink error could be received.
    RequestFailed,
    /// A netlink message could not be decoded.
    DecodeError,
    /// A netlink message or attribute could not be encoded.
    EncodeError,
    /// The netlink socket failed with an I/O error.
    IoError,
    /// The caller supplied an invalid configuration or argument.
    InvalidInput,
    /// The requested object does not exist.
    NotFound,
    /// A dump was interrupted or messages were lost; retry it.
    IncompleteDump,
}

/// Alias for [`ErrorKind`].
pub type XfrmErrorKind = ErrorKind;

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bug => "bug",
            Self::NetlinkError => "netlink_error",
            Self::RequestFailed => "request_failed",
            Self::DecodeError => "decode_error",
            Self::EncodeError => "encode_error",
            Self::IoError => "io_error",
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::IncompleteDump => "incomplete_dump",
        })
    }
}

/// Error returned by XFRM netlink requests.
///
/// `kind` and `msg` are the stable public view of the error. Other details,
/// such as the errno and the attached netlink message, are available through
/// [`XfrmError::raw_os_error`] and [`XfrmError::netlink_message`]. Underlying
/// failures are returned by [`std::error::Error::source`].
///
/// This struct is `#[non_exhaustive]`, it can not be built with a struct
/// literal outside of this crate. Use [`XfrmError::new`] or
/// [`XfrmError::invalid_input`] instead.
#[derive(Debug)]
#[non_exhaustive]
pub struct XfrmError {
    /// The kind of this error.
    pub kind: ErrorKind,
    /// Human-readable error message.
    pub msg: String,
    errno: Option<i32>,
    netlink_msg: Option<Box<NetlinkMessage<XfrmMessage>>>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Display for XfrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for XfrmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl From<EncodeError> for XfrmError {
    fn from(err: EncodeError) -> Self {
        Self::from_encode_error(err)
    }
}

impl From<NetlinkProtoError> for XfrmError {
    fn from(err: NetlinkProtoError) -> Self {
        Self::from_netlink_proto_error(err)
    }
}

impl From<ErrorMessage> for XfrmError {
    fn from(err: ErrorMessage) -> Self {
        Self::from_netlink_error(err)
    }
}

impl XfrmError {
    /// Create an error with the given kind and message.
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: None,
            source: None,
        }
    }

    /// Create an invalid-input error from the given message.
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, msg)
    }

    /// Return the kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the human-readable message of this error.
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// Return the positive OS error number carried by a kernel netlink
    /// error or a failed dump reply.
    ///
    /// Returns `None` for errors that did not carry a kernel error code.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.errno
    }

    /// Whether the kernel reported `EEXIST`, for example because an XFRM
    /// state or policy already exists.
    pub fn is_exists(&self) -> bool {
        matches!(self.raw_os_error(), Some(code) if code == libc::EEXIST)
    }

    /// Whether the kernel reported `ESRCH` or `ENOENT`, for example
    /// because an XFRM state or policy does not exist.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self.raw_os_error(),
            Some(code) if code == libc::ESRCH || code == libc::ENOENT
        )
    }

    /// Return the attached netlink request or unexpected reply, when present.
    pub fn netlink_message(&self) -> Option<&NetlinkMessage<XfrmMessage>> {
        self.netlink_msg.as_deref()
    }

    /// Create an incomplete-dump error.
    pub fn incomplete_dump() -> Self {
        Self::new(
            ErrorKind::IncompleteDump,
            "Netlink dump was incomplete or interrupted; retry the dump",
        )
    }

    /// Create an error for a request that completed without a response.
    pub fn request_failed() -> Self {
        Self::new(ErrorKind::RequestFailed, "A netlink request failed")
    }

    /// Create an error from an unexpected reply message.
    pub fn unexpected_message(message: NetlinkMessage<XfrmMessage>) -> Self {
        let msg = format!("Received an unexpected message {message:?}");
        Self {
            kind: ErrorKind::Bug,
            msg,
            errno: None,
            netlink_msg: Some(Box::new(message)),
            source: None,
        }
    }

    /// Create an error retaining a kernel [`ErrorMessage`] as its source.
    pub fn from_netlink_error(mut err: ErrorMessage) -> Self {
        let errno = (err.code != 0).then_some(err.code.saturating_abs());
        let msg = format!("Netlink error: {err}");
        let kind = Self::kind_for_errno(errno);
        err.original_request.clear();
        Self {
            kind,
            msg,
            errno,
            netlink_msg: None,
            source: Some(Box::new(err)),
        }
    }

    /// Create an error from a failed dump termination code.
    pub fn netlink_dump_error(code: i32) -> Self {
        let errno = (code != 0).then_some(code.saturating_abs());
        let err = io::Error::from_raw_os_error(errno.unwrap_or(0));
        let msg = format!("Netlink dump failed: {err}");
        let kind = Self::kind_for_errno(errno);
        Self {
            kind,
            msg,
            errno,
            netlink_msg: None,
            source: Some(Box::new(err)),
        }
    }

    fn from_encode_error(err: EncodeError) -> Self {
        let kind = if err.kind == EncodeErrorKind::InvalidValue {
            ErrorKind::InvalidInput
        } else {
            ErrorKind::EncodeError
        };
        let msg = if kind == ErrorKind::InvalidInput {
            err.msg.clone()
        } else {
            format!("Failed to encode an XFRM message: {err}")
        };
        Self {
            kind,
            msg,
            errno: None,
            netlink_msg: None,
            source: Some(Box::new(err)),
        }
    }

    fn from_netlink_proto_error(err: NetlinkProtoError) -> Self {
        let errno = match &err {
            NetlinkProtoError::SocketIo(io_err) => io_err.raw_os_error(),
            _ => None,
        };
        let (kind, msg) = match &err {
            NetlinkProtoError::SocketIo(io_err) => {
                (ErrorKind::IoError, format!("Netlink I/O failed: {io_err}"))
            }
            NetlinkProtoError::Decode(decode_err) => (
                ErrorKind::DecodeError,
                format!("Failed to decode netlink packet: {decode_err}"),
            ),
            NetlinkProtoError::Encode(encode_err) => (
                ErrorKind::EncodeError,
                format!("Failed to encode an XFRM message: {encode_err}"),
            ),
            _ => (
                ErrorKind::NetlinkError,
                format!("Netlink request failed: {err}"),
            ),
        };
        Self {
            kind,
            msg,
            errno,
            netlink_msg: None,
            source: Some(Box::new(err)),
        }
    }

    fn kind_for_errno(errno: Option<i32>) -> ErrorKind {
        match errno {
            Some(libc::ESRCH) | Some(libc::ENOENT) => ErrorKind::NotFound,
            _ => ErrorKind::NetlinkError,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use netlink_packet_core::{
        EncodeError, ErrorMessage, ExtendedAckAttribute, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_xfrm::{XfrmMessage, XfrmStateModifyMessage};
    use netlink_proto::NetlinkProtoError;

    use super::{ErrorKind, XfrmError};

    #[test]
    fn error_kind_display() {
        for (kind, name) in [
            (ErrorKind::Bug, "bug"),
            (ErrorKind::NetlinkError, "netlink_error"),
            (ErrorKind::RequestFailed, "request_failed"),
            (ErrorKind::DecodeError, "decode_error"),
            (ErrorKind::EncodeError, "encode_error"),
            (ErrorKind::IoError, "io_error"),
            (ErrorKind::InvalidInput, "invalid_input"),
            (ErrorKind::NotFound, "not_found"),
            (ErrorKind::IncompleteDump, "incomplete_dump"),
        ] {
            assert_eq!(name, kind.to_string());
        }
    }

    #[test]
    fn invalid_input_reports_kind_and_message() {
        let err = XfrmError::invalid_input("bad input");

        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.msg, "bad input");
        assert_eq!(err.message(), "bad input");
        assert_eq!("invalid_input: bad input", err.to_string());
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn source_exposes_netlink_error() {
        let error = XfrmError::from_netlink_error(ErrorMessage::new(-22, Vec::new(), Vec::new()));

        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        assert_eq!(error.raw_os_error(), Some(22));
    }

    #[test]
    fn source_exposes_protocol_error() {
        let error = XfrmError::from(NetlinkProtoError::ConnectionClosed);

        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
    }

    #[test]
    fn source_exposes_encode_error() {
        let error = XfrmError::from(EncodeError::too_large("attribute"));

        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(error.kind(), ErrorKind::EncodeError);
    }

    #[test]
    fn protocol_errors_are_classified() {
        let error = XfrmError::from(NetlinkProtoError::SocketIo(io::Error::from_raw_os_error(
            13,
        )));
        assert_eq!(error.kind(), ErrorKind::IoError);
        assert_eq!(error.raw_os_error(), Some(13));
        assert!(error.msg.contains("Permission denied"));
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn display_includes_extended_ack_message() {
        let error = XfrmError::from_netlink_error(ErrorMessage::new(
            -22,
            Vec::new(),
            vec![ExtendedAckAttribute::Msg(
                "Invalid prefix length".to_string(),
            )],
        ));

        assert!(error.to_string().ends_with(": Invalid prefix length"));
    }

    #[test]
    fn display_names_incomplete_dump_correctly() {
        let error = XfrmError::incomplete_dump();
        assert_eq!(error.kind(), ErrorKind::IncompleteDump);
        assert!(error.to_string().contains("retry"));
        assert_eq!(error.raw_os_error(), None);
    }

    #[test]
    fn display_names_dump_error_code() {
        let error = XfrmError::netlink_dump_error(-19);
        assert_eq!(error.kind(), ErrorKind::NetlinkError);
        assert_eq!(error.raw_os_error(), Some(19));
        assert!(error.to_string().contains("Netlink dump failed"));
        assert!(error.to_string().contains("No such device"));
    }

    #[test]
    fn unexpected_message_is_exposed() {
        let message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(XfrmMessage::NewSa(XfrmStateModifyMessage::default())),
        );
        let error = XfrmError::unexpected_message(message.clone());

        assert_eq!(error.kind(), ErrorKind::Bug);
        assert_eq!(error.netlink_message(), Some(&message));
        assert!(error.msg.contains("unexpected message"));
    }

    #[test]
    fn classifies_kernel_errno() {
        let exists =
            XfrmError::from_netlink_error(ErrorMessage::new(-libc::EEXIST, Vec::new(), Vec::new()));
        assert_eq!(exists.raw_os_error(), Some(libc::EEXIST));
        assert!(exists.is_exists());
        assert!(!exists.is_not_found());
        assert_eq!(exists.kind(), ErrorKind::NetlinkError);

        let esrch =
            XfrmError::from_netlink_error(ErrorMessage::new(-libc::ESRCH, Vec::new(), Vec::new()));
        assert_eq!(esrch.raw_os_error(), Some(libc::ESRCH));
        assert!(esrch.is_not_found());
        assert!(!esrch.is_exists());
        assert_eq!(esrch.kind(), ErrorKind::NotFound);

        let enoent =
            XfrmError::from_netlink_error(ErrorMessage::new(-libc::ENOENT, Vec::new(), Vec::new()));
        assert!(enoent.is_not_found());
        assert_eq!(enoent.kind(), ErrorKind::NotFound);

        let dump = XfrmError::netlink_dump_error(-libc::ENODEV);
        assert_eq!(dump.raw_os_error(), Some(libc::ENODEV));
        assert!(!dump.is_exists());
        assert_eq!(dump.kind(), ErrorKind::NetlinkError);

        let ack = XfrmError::from_netlink_error(ErrorMessage::new(0, Vec::new(), Vec::new()));
        assert_eq!(ack.raw_os_error(), None);

        let request_failed = XfrmError::new(ErrorKind::RequestFailed, "A netlink request failed");
        assert_eq!(request_failed.raw_os_error(), None);
        assert!(!request_failed.is_exists());
        assert!(!request_failed.is_not_found());
    }
}
