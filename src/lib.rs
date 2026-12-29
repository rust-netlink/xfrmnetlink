// SPDX-License-Identifier: MIT

#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![allow(clippy::module_inception)]

pub use netlink_packet_core as packet_core;
pub use netlink_packet_xfrm as packet_xfrm;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

mod connection;
pub use crate::connection::*;

mod constants;
pub use crate::constants::*;

mod dump_stream;

mod errors;
pub use crate::errors::*;

mod handle;
pub use crate::handle::*;

mod macros;

mod notification;
pub use crate::notification::*;

mod policy;
pub use crate::policy::*;

mod state;
pub use crate::state::*;

pub(crate) fn security_context(
    secctx: &[u8],
) -> Result<netlink_packet_xfrm::XfrmSecurityCtx, XfrmError> {
    netlink_packet_xfrm::XfrmSecurityCtx::new(
        netlink_packet_xfrm::XfrmSecurityCtxAlg::Selinux,
        netlink_packet_xfrm::XfrmSecurityCtxDoi::Lsm,
        secctx,
    )
    .map_err(XfrmError::from)
}

pub(crate) fn selector(
    src_addr: std::net::IpAddr,
    src_prefix_len: u8,
    dst_addr: std::net::IpAddr,
    dst_prefix_len: u8,
) -> Result<netlink_packet_xfrm::XfrmSelector, XfrmError> {
    netlink_packet_xfrm::XfrmSelector::new(src_addr, src_prefix_len, dst_addr, dst_prefix_len)
        .map_err(XfrmError::from)
}

/// Check what `XfrmSelector::new()` ensures, as callers can also create and
/// modify selectors without it.
pub(crate) fn validate_selector(
    selector: netlink_packet_xfrm::XfrmSelector,
) -> Result<netlink_packet_xfrm::XfrmSelector, XfrmError> {
    let max_prefix_len = match selector.family {
        netlink_packet_xfrm::XfrmAddressFamily::Inet => 32,
        netlink_packet_xfrm::XfrmAddressFamily::Inet6 => 128,
        _ => {
            return Err(XfrmError::invalid_input(
                "XFRM selectors require an IPv4 or IPv6 address family",
            ))
        }
    };
    if selector.prefixlen_s > max_prefix_len || selector.prefixlen_d > max_prefix_len {
        return Err(XfrmError::invalid_input(
            "XFRM selector prefix length exceeds the address length",
        ));
    }
    Ok(selector)
}

pub(crate) fn validate_address_pair(
    src_addr: std::net::IpAddr,
    dst_addr: std::net::IpAddr,
) -> Result<(), XfrmError> {
    netlink_packet_xfrm::XfrmUserSaInfo::new(src_addr, dst_addr)
        .map(|_| ())
        .map_err(XfrmError::from)
}

pub(crate) fn validate_state_protocol(
    protocol: netlink_packet_xfrm::XfrmStateProtocol,
) -> Result<netlink_packet_xfrm::XfrmStateProtocol, XfrmError> {
    if matches!(protocol, netlink_packet_xfrm::XfrmStateProtocol::Unspec) {
        return Err(XfrmError::invalid_input(
            "XFRM state identifiers require a concrete protocol",
        ));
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

    use netlink_packet_xfrm::{XfrmSelector, XfrmStateProtocol};

    use super::{
        security_context, selector, validate_address_pair, validate_selector,
        validate_state_protocol,
    };
    use crate::ErrorKind;

    #[test]
    fn security_context_rejects_overlong_values() {
        let max = security_context(&[b'a'; 255]).unwrap();
        assert_eq!(max.context().len(), 255);

        let err = security_context(&[b'a'; 256]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::EncodeError);
    }

    #[test]
    fn selector_rejects_mismatched_families_and_prefixes() {
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();

        assert_eq!(
            selector(v4, 24, v6, 64).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            selector(v4, 33, v4, 24).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(selector(v4, 24, v4, 24).is_ok());
    }

    #[test]
    fn validate_selector_checks_modified_selectors() {
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();

        assert!(validate_selector(XfrmSelector::default()).is_err());
        for (addr, max) in [(v4, 32), (v6, 128)] {
            let valid = selector(addr, max, addr, max).unwrap();
            assert_eq!(validate_selector(valid).unwrap(), valid);

            let mut invalid = valid;
            invalid.prefixlen_s = max + 1;
            assert_eq!(
                validate_selector(invalid).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );

            let mut invalid = valid;
            invalid.prefixlen_d = max + 1;
            assert_eq!(
                validate_selector(invalid).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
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
        assert_eq!(
            validate_state_protocol(XfrmStateProtocol::Unspec)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert!(validate_state_protocol(XfrmStateProtocol::Esp).is_ok());
        assert!(validate_state_protocol(XfrmStateProtocol::Other(255)).is_ok());
    }
}
