// SPDX-License-Identifier: MIT

//! This crate provides methods to manipulate IPsec tunnel resources (policies, SAs)
//! via the netlink protocol.
//!
//! # Upstream crate re-exports
//!
//! The [`packet_core`], [`packet_xfrm`], [`proto`] and [`sys`] modules re-export
//! the upstream crates whose types are part of this crate's public API.

#![warn(missing_docs)]
#![allow(clippy::module_inception)]
#![allow(clippy::result_large_err)]

pub use netlink_packet_core as packet_core;
pub use netlink_packet_xfrm as packet_xfrm;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

mod connection;
pub use crate::connection::*;

mod constants;
pub use crate::constants::*;

mod errors;
pub use crate::errors::*;

mod handle;
pub use crate::handle::*;

mod macros;

mod policy;
pub use crate::policy::*;

mod state;
pub use crate::state::*;

pub(crate) fn security_context(
    secctx: &[u8],
) -> Result<netlink_packet_xfrm::XfrmSecurityCtx, Error> {
    netlink_packet_xfrm::XfrmSecurityCtx::new(
        netlink_packet_xfrm::XfrmSecurityCtxAlg::Selinux,
        netlink_packet_xfrm::XfrmSecurityCtxDoi::Lsm,
        secctx,
    )
    .map_err(Error::Encode)
}

pub(crate) fn selector(
    src_addr: std::net::IpAddr,
    src_prefix_len: u8,
    dst_addr: std::net::IpAddr,
    dst_prefix_len: u8,
) -> Result<netlink_packet_xfrm::XfrmSelector, Error> {
    netlink_packet_xfrm::XfrmSelector::new(src_addr, src_prefix_len, dst_addr, dst_prefix_len)
        .map_err(Error::Encode)
}

pub(crate) fn validate_address_pair(
    src_addr: std::net::IpAddr,
    dst_addr: std::net::IpAddr,
) -> Result<(), Error> {
    netlink_packet_xfrm::XfrmUserSaInfo::new(src_addr, dst_addr)
        .map(|_| ())
        .map_err(Error::Encode)
}

pub(crate) fn validate_state_protocol(
    protocol: netlink_packet_xfrm::XfrmStateProtocol,
) -> Result<netlink_packet_xfrm::XfrmStateProtocol, Error> {
    if matches!(protocol, netlink_packet_xfrm::XfrmStateProtocol::Unspec) {
        return Err(Error::Encode(netlink_packet_core::EncodeError::new(
            netlink_packet_core::EncodeErrorKind::InvalidValue,
            "XFRM state identifiers require a concrete protocol",
        )));
    }
    Ok(protocol)
}

pub(crate) fn replace_attribute(
    attributes: &mut Vec<netlink_packet_xfrm::XfrmAttribute>,
    is_same: impl Fn(&netlink_packet_xfrm::XfrmAttribute) -> bool,
    attribute: netlink_packet_xfrm::XfrmAttribute,
) {
    attributes.retain(|attr| !is_same(attr));
    attributes.push(attribute);
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_xfrm::XfrmStateProtocol;

    use super::{
        security_context, selector, validate_address_pair, validate_state_protocol, Error,
    };

    #[test]
    fn security_context_rejects_overlong_values() {
        let max = security_context(&[b'a'; 255]).unwrap();
        assert_eq!(max.context().len(), 255);

        let err = security_context(&[b'a'; 256]).unwrap_err();
        assert!(matches!(err, Error::Encode(_)));
    }

    #[test]
    fn selector_rejects_mismatched_families_and_prefixes() {
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();

        assert!(matches!(selector(v4, 24, v6, 64), Err(Error::Encode(_))));
        assert!(matches!(selector(v4, 33, v4, 24), Err(Error::Encode(_))));
        assert!(selector(v4, 24, v4, 24).is_ok());
    }

    #[test]
    fn address_pair_rejects_mismatched_families() {
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();

        assert!(validate_address_pair(v4, v6).is_err());
        assert!(validate_address_pair(v4, v4).is_ok());
    }

    #[test]
    fn state_identifier_requires_concrete_protocol() {
        assert!(matches!(
            validate_state_protocol(XfrmStateProtocol::Unspec),
            Err(Error::Encode(_))
        ));
        assert!(validate_state_protocol(XfrmStateProtocol::Esp).is_ok());
        assert!(validate_state_protocol(XfrmStateProtocol::Other(255)).is_ok());
    }
}
