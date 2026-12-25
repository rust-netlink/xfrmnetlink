// SPDX-License-Identifier: MIT

use thiserror::Error;

use netlink_packet_core::{EncodeError, ErrorMessage, NetlinkMessage};
use netlink_packet_xfrm::XfrmMessage;
use netlink_proto::NetlinkProtoError;

#[derive(Debug, Error)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum Error {
    #[error("Received an unexpected message {0:?}")]
    UnexpectedMessage(NetlinkMessage<XfrmMessage>),

    #[error("Received a netlink error message {0}")]
    NetlinkError(#[source] ErrorMessage),

    #[error("A netlink request failed")]
    RequestFailed,

    #[error("A netlink protocol error occurred: {0}")]
    NetlinkProtoError(#[source] NetlinkProtoError),

    #[error("A netlink dump failed with code {0}")]
    NetlinkDumpError(i32),

    #[error("Failed to encode an XFRM message: {0}")]
    Encode(#[source] EncodeError),
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        EncodeError, ErrorMessage, ExtendedAckAttribute,
    };
    use netlink_proto::NetlinkProtoError;

    use super::Error;

    #[test]
    fn source_exposes_netlink_error() {
        let error =
            Error::NetlinkError(ErrorMessage::new(-22, Vec::new(), Vec::new()));

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn source_exposes_protocol_error() {
        let error =
            Error::NetlinkProtoError(NetlinkProtoError::ConnectionClosed);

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
    fn display_names_dump_error_code() {
        assert_eq!(
            Error::NetlinkDumpError(-19).to_string(),
            "A netlink dump failed with code -19"
        );
    }
}
