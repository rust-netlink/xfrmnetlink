// SPDX-License-Identifier: MIT

use std::fmt;

use netlink_packet_core::{EncodeError, ErrorMessage, NetlinkMessage};
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::NetlinkProtoError;

/// Errors returned by XFRM netlink requests.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The kernel replied with a message type that was not expected for the
    /// request.
    ///
    /// The message is boxed to keep `Error` small enough to return by value.
    UnexpectedMessage(Box<NetlinkMessage<XfrmMessage>>),

    /// The kernel replied with a netlink error message.
    NetlinkError(ErrorMessage),

    /// A single-value query completed without returning a response
    /// message.
    RequestFailed,

    /// The netlink connection or protocol failed.
    NetlinkProtoError(NetlinkProtoError),

    /// The netlink dump was incomplete because messages were lost or the
    /// dump was inconsistent; the operation can be retried.
    IncompleteDump,

    /// A netlink dump completed with a non-zero kernel error code.
    ///
    /// Use [`Error::raw_os_error`] to obtain the positive OS error
    /// number.
    NetlinkDumpError(i32),

    /// An XFRM message or attribute could not be encoded.
    Encode(EncodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMessage(msg) => {
                write!(f, "Received an unexpected message {msg:?}")
            }
            Self::NetlinkError(err) => {
                write!(f, "Received a netlink error message {err}")
            }
            Self::RequestFailed => write!(f, "A netlink request failed"),
            Self::NetlinkProtoError(err) => {
                write!(f, "A netlink protocol error occurred: {err}")
            }
            Self::IncompleteDump => write!(
                f,
                "Netlink dump was incomplete or interrupted; retry the dump"
            ),
            Self::NetlinkDumpError(code) => {
                write!(f, "A netlink dump failed with code {code}")
            }
            Self::Encode(err) => {
                write!(f, "Failed to encode an XFRM message: {err}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NetlinkError(err) => Some(err),
            Self::NetlinkProtoError(err) => Some(err),
            Self::Encode(err) => Some(err),
            _ => None,
        }
    }
}

impl Error {
    /// Return the positive OS error number carried by a kernel netlink
    /// error or a failed dump reply.
    ///
    /// Returns `None` for errors that did not carry a kernel error code.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Error::NetlinkError(err) => {
                let code = err.code.abs();
                (code != 0).then_some(code)
            }
            Error::NetlinkDumpError(code) => {
                let code = code.abs();
                (code != 0).then_some(code)
            }
            _ => None,
        }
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
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{EncodeError, ErrorMessage, ExtendedAckAttribute};
    use netlink_proto::NetlinkProtoError;

    use super::Error;

    #[test]
    fn source_exposes_netlink_error() {
        let error = Error::NetlinkError(ErrorMessage::new(-22, Vec::new(), Vec::new()));

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn source_exposes_protocol_error() {
        let error = Error::NetlinkProtoError(NetlinkProtoError::ConnectionClosed);

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn source_exposes_encode_error() {
        let error = Error::Encode(EncodeError::too_large("attribute"));

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn display_includes_extended_ack_message() {
        let error = Error::NetlinkError(ErrorMessage::new(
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
        let error = Error::IncompleteDump;
        assert!(error.to_string().contains("retry"));
        assert_eq!(error.raw_os_error(), None);
    }

    #[test]
    fn display_names_dump_error_code() {
        assert_eq!(
            Error::NetlinkDumpError(-19).to_string(),
            "A netlink dump failed with code -19"
        );
    }

    #[test]
    fn classifies_kernel_errno() {
        let exists = Error::NetlinkError(ErrorMessage::new(-libc::EEXIST, Vec::new(), Vec::new()));
        assert_eq!(exists.raw_os_error(), Some(libc::EEXIST));
        assert!(exists.is_exists());
        assert!(!exists.is_not_found());

        let esrch = Error::NetlinkError(ErrorMessage::new(-libc::ESRCH, Vec::new(), Vec::new()));
        assert_eq!(esrch.raw_os_error(), Some(libc::ESRCH));
        assert!(esrch.is_not_found());
        assert!(!esrch.is_exists());

        let enoent = Error::NetlinkError(ErrorMessage::new(-libc::ENOENT, Vec::new(), Vec::new()));
        assert!(enoent.is_not_found());

        let dump = Error::NetlinkDumpError(-libc::ENODEV);
        assert_eq!(dump.raw_os_error(), Some(libc::ENODEV));
        assert!(!dump.is_exists());

        let ack = Error::NetlinkError(ErrorMessage::new(0, Vec::new(), Vec::new()));
        assert_eq!(ack.raw_os_error(), None);
        assert_eq!(Error::RequestFailed.raw_os_error(), None);
        assert!(!Error::RequestFailed.is_exists());
        assert!(!Error::RequestFailed.is_not_found());
    }
}
