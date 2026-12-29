// SPDX-License-Identifier: MIT

//! Guards the crate's public API surface.

#![allow(unused_imports)]

use std::fmt::Debug;

#[test]
fn crate_root_types_are_nameable() {
    use xfrmnetlink::{
        AcquireNotification, ErrorKind, ExpireNotification, Handle, Notification,
        PolicyDeleteRequest, PolicyDumpRequest, PolicyExpireNotification, PolicyFlushRequest,
        PolicyGetDefaultRequest, PolicyGetSpdInfoRequest, PolicyHandle, PolicyLookupRequest,
        PolicyModifyRequest, PolicySetDefaultRequest, PolicySetSpdInfoRequest, ReportNotification,
        StateAllocSpiRequest, StateDeleteRequest, StateDumpRequest, StateFlushRequest,
        StateGetSadInfoRequest, StateHandle, StateLookupRequest, StateModifyRequest, XfrmError,
        XfrmErrorKind, AUTH_ALG_NULL, COMP_ALG_DEFLATE, ENC_ALG_NULL,
    };
}

#[test]
fn upstream_modules_are_reexported() {
    let _: Option<xfrmnetlink::packet_core::NetlinkMessage<xfrmnetlink::packet_xfrm::XfrmMessage>> =
        None;
    let _: Option<xfrmnetlink::packet_xfrm::XfrmMessage> = None;
    fn _accept_socket<S: xfrmnetlink::sys::AsyncSocket>() {}
    fn _accept_connection<S: xfrmnetlink::sys::AsyncSocket>(
        _conn: xfrmnetlink::proto::Connection<xfrmnetlink::packet_xfrm::XfrmMessage, S>,
    ) {
    }
}

/// Downstream crates may depend on `xfrmnetlink` alone, so the exported macros
/// must not name the upstream crates.
mod macros_without_upstream_crates {
    // Hide the upstream crates that this package itself depends on.
    mod netlink_packet_core {}
    mod netlink_packet_xfrm {}

    use xfrmnetlink::packet_core::NetlinkMessage;
    use xfrmnetlink::packet_xfrm::{XfrmMessage, XfrmStateModifyMessage};
    use xfrmnetlink::{try_nl, try_xfrmnl, ErrorKind, XfrmError};

    fn unwrap_new_sa(
        msg: Result<NetlinkMessage<XfrmMessage>, XfrmError>,
    ) -> Result<XfrmStateModifyMessage, XfrmError> {
        Ok(try_xfrmnl!(msg, XfrmMessage::NewSa))
    }

    fn check_ack(msg: Result<NetlinkMessage<XfrmMessage>, XfrmError>) -> Result<(), XfrmError> {
        try_nl!(msg);
        Ok(())
    }

    #[test]
    fn exported_macros_use_reexported_types() {
        let state = XfrmStateModifyMessage::default();
        let msg = NetlinkMessage::from(XfrmMessage::NewSa(state.clone()));

        assert_eq!(unwrap_new_sa(Ok(msg.clone())).unwrap(), state);
        assert_eq!(check_ack(Ok(msg)).unwrap_err().kind(), ErrorKind::Bug);
    }
}

#[test]
fn request_types_implement_debug_and_clone() {
    fn assert_traits<T: Debug + Clone>() {}

    assert_traits::<xfrmnetlink::PolicyDeleteRequest>();
    assert_traits::<xfrmnetlink::PolicyDumpRequest>();
    assert_traits::<xfrmnetlink::PolicyFlushRequest>();
    assert_traits::<xfrmnetlink::PolicyGetDefaultRequest>();
    assert_traits::<xfrmnetlink::PolicyGetSpdInfoRequest>();
    assert_traits::<xfrmnetlink::PolicyLookupRequest>();
    assert_traits::<xfrmnetlink::PolicyModifyRequest>();
    assert_traits::<xfrmnetlink::PolicySetDefaultRequest>();
    assert_traits::<xfrmnetlink::PolicySetSpdInfoRequest>();
    assert_traits::<xfrmnetlink::StateAllocSpiRequest>();
    assert_traits::<xfrmnetlink::StateDeleteRequest>();
    assert_traits::<xfrmnetlink::StateDumpRequest>();
    assert_traits::<xfrmnetlink::StateFlushRequest>();
    assert_traits::<xfrmnetlink::StateGetSadInfoRequest>();
    assert_traits::<xfrmnetlink::StateLookupRequest>();
    assert_traits::<xfrmnetlink::StateModifyRequest>();
}

#[test]
fn error_sources_are_public() {
    use netlink_proto::NetlinkProtoError;

    use xfrmnetlink::packet_core::{EncodeError, ErrorMessage};
    use xfrmnetlink::{ErrorKind, XfrmError};

    let err = XfrmError::from(ErrorMessage::new(-22, Vec::new(), Vec::new()));
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(err.kind(), ErrorKind::NetlinkError);
    let err = XfrmError::from(NetlinkProtoError::ConnectionClosed);
    assert!(std::error::Error::source(&err).is_some());
    let err = XfrmError::from(EncodeError::too_large("attribute"));
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(err.kind(), ErrorKind::EncodeError);
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[tokio::test]
async fn request_setters_replace_single_valued_attributes() {
    use std::net::{IpAddr, Ipv4Addr};

    use xfrmnetlink::new_connection;
    use xfrmnetlink::packet_xfrm::{
        XfrmAttribute, XfrmPolicyType, XfrmSaExtraFlags, XfrmStateProtocol,
    };

    let (_connection, handle, _) = new_connection().unwrap();
    let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();

    let mut state = handle
        .state()
        .add(v4, v4)
        .unwrap()
        .ifid(1)
        .ifid(2)
        .mark(3, 0xff)
        .mark(4, 0xffff)
        .extra_flags(XfrmSaExtraFlags::DontEncapDscp)
        .extra_flags(XfrmSaExtraFlags::OseqMayWrap)
        .output_mark(1, 1)
        .output_mark(2, 2)
        .security_context(b"a")
        .unwrap()
        .security_context(b"b")
        .unwrap()
        .tfc_pad_length(1)
        .tfc_pad_length(2);
    let attrs = &state.message_mut().attributes;
    assert_eq!(attrs.len(), 7);
    assert_eq!(
        attrs
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::IfId(_)))
            .count(),
        1
    );
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::IfId(2))));
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::Mark(mark) if mark.value == 4 && mark.mask == 0xffff
    )));
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::SaExtraFlags(flags)
            if *flags == XfrmSaExtraFlags::OseqMayWrap
    )));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::SetMark(2))));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::SetMarkMask(2))));
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::SecurityContext(ctx) if ctx.context() == b"b"
    )));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::TfcPadding(2))));

    let mut cleared = handle
        .state()
        .add(v4, v4)
        .unwrap()
        .output_mark(1, 1)
        .output_mark(0, 0);
    assert!(
        !cleared.message_mut().attributes.iter().any(|attr| matches!(
            attr,
            XfrmAttribute::SetMark(_) | XfrmAttribute::SetMarkMask(_)
        ))
    );

    let mut policy = handle
        .policy()
        .add(v4, 24, v4, 24)
        .unwrap()
        .ptype(XfrmPolicyType::Main)
        .ptype(XfrmPolicyType::Sub)
        .ifid(1)
        .ifid(2)
        .mark(1, 1)
        .mark(2, 2)
        .security_context(b"a")
        .unwrap()
        .security_context(b"b")
        .unwrap();
    let attrs = &policy.message_mut().attributes;
    assert_eq!(attrs.len(), 4);
    assert_eq!(
        attrs
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::PolicyType(_)))
            .count(),
        1
    );
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::PolicyType(ptype) if ptype.policy_type == XfrmPolicyType::Sub
    )));

    let mut delete = handle
        .state()
        .delete(v4, v4, XfrmStateProtocol::Esp, 1)
        .unwrap()
        .mark(1, 1)
        .mark(2, 2);
    assert_eq!(
        delete
            .message_mut()
            .attributes
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::Mark(_)))
            .count(),
        1
    );

    let mut alloc = handle
        .state()
        .alloc_spi(v4, v4)
        .unwrap()
        .mark(1, 1)
        .mark(2, 2)
        .ifid(1)
        .ifid(2);
    let attrs = &alloc.message_mut().attributes;
    assert_eq!(
        attrs
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::Mark(_)))
            .count(),
        1
    );
    assert_eq!(
        attrs
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::IfId(_)))
            .count(),
        1
    );
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[tokio::test]
async fn request_builders_validate_inputs() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use xfrmnetlink::packet_xfrm::{
        XfrmAddressFamily, XfrmAttribute, XfrmMode, XfrmPolicyDirection, XfrmSelector,
        XfrmSpdInfoAttribute, XfrmStateFilterProtocol, XfrmStateFlags, XfrmStateProtocol,
    };
    use xfrmnetlink::{new_connection, ErrorKind, XfrmError};

    fn assert_invalid_input<T: Debug>(result: Result<T, XfrmError>) {
        let err = result.unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "unexpected error: {err}"
        );
    }

    let (_connection, handle, _) = new_connection().unwrap();
    let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
    let v6: IpAddr = Ipv6Addr::LOCALHOST.into();

    assert_invalid_input(handle.policy().add(v4, 24, v6, 64));
    assert_invalid_input(handle.policy().lookup(v4, 24, v6, 64));
    // The kernel does not validate these selectors but reports ENOENT, which
    // looks like the policy is already gone.
    let unspec = XfrmSelector::default();
    assert_invalid_input(handle.policy().delete_with_selector(unspec));
    assert_invalid_input(handle.policy().lookup_with_selector(unspec));
    let state = handle.state().add(v4, v4).unwrap();
    assert!(state.clone().selector(unspec).is_ok());
    let mut too_long = XfrmSelector::new(v4, 24, v4, 24).unwrap();
    too_long.prefixlen_d = 33;
    assert_invalid_input(state.selector(too_long));
    assert_invalid_input(handle.state().add(v4, v6));
    assert_invalid_input(handle.state().lookup(v4, v6, XfrmStateProtocol::Esp, 1));
    assert_invalid_input(handle.state().lookup(v4, v4, XfrmStateProtocol::Unspec, 1));
    assert_invalid_input(handle.state().delete(v4, v4, XfrmStateProtocol::Unspec, 1));
    assert!(handle
        .state()
        .lookup(v4, v4, XfrmStateProtocol::Esp, 0x1234)
        .is_ok());
    assert!(handle
        .state()
        .delete(v4, v4, XfrmStateProtocol::Esp, 0x1234)
        .is_ok());
    let mut lookup = handle
        .state()
        .lookup(v4, v4, XfrmStateProtocol::Esp, 0x1234)
        .unwrap();
    assert_eq!(
        lookup.message_mut().user_sa_id.protocol,
        XfrmStateProtocol::Esp
    );
    assert_eq!(lookup.message_mut().user_sa_id.spi, 0x1234);
    let mut flush = handle
        .state()
        .flush()
        .protocol(XfrmStateFilterProtocol::IpsecAny);
    assert_eq!(
        flush.message_mut().protocol,
        XfrmStateFilterProtocol::IpsecAny
    );

    let mut req = handle
        .policy()
        .add(v4, 24, v4, 24)
        .unwrap()
        .direction(XfrmPolicyDirection::Out);
    assert_eq!(
        req.message_mut().user_policy_info.direction,
        XfrmPolicyDirection::Out
    );
    assert_eq!(
        req.message_mut().user_policy_info.selector.family,
        XfrmAddressFamily::Inet
    );
    assert_invalid_input(req.clone().add_state_template(
        v4,
        v6,
        XfrmStateProtocol::Esp,
        XfrmMode::Tunnel,
        1,
    ));
    assert_invalid_input(req.add_state_template(
        v4,
        v4,
        XfrmStateProtocol::Unspec,
        XfrmMode::Tunnel,
        1,
    ));
    assert!(handle
        .state()
        .add(v4, v4)
        .unwrap()
        .security_context(&[b'a'; 256])
        .is_err());

    let mut dump = handle
        .state()
        .dump()
        .address_filter(v4, 24, v4, 24)
        .unwrap()
        .address_filter(v4, 16, v4, 16)
        .unwrap()
        .protocol(XfrmStateFilterProtocol::Esp);
    let attrs = &dump.message_mut().attributes;
    assert_eq!(
        attrs
            .iter()
            .filter(|attr| matches!(attr, XfrmAttribute::AddressFilter(_)))
            .count(),
        1
    );
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::Protocol(XfrmStateFilterProtocol::Esp))));

    assert!(handle
        .state()
        .dump()
        .address_filter(v4, 24, v6, 64)
        .is_err());

    let alloc = handle.state().alloc_spi(v4, v4).unwrap();
    assert!(alloc.protocol(XfrmStateProtocol::Comp).is_ok());
    assert!(handle
        .state()
        .alloc_spi(v4, v4)
        .unwrap()
        .protocol(XfrmStateProtocol::Comp)
        .unwrap()
        .spi_range(0x100, 0x20000)
        .is_err());

    assert!(handle.policy().set_spdinfo().hthresh4(33, 1).is_err());
    assert!(handle.policy().set_spdinfo().hthresh6(129, 1).is_err());
    assert!(handle
        .state()
        .add(v4, v4)
        .unwrap()
        .replay_window(4097)
        .is_err());
    assert!(handle
        .state()
        .add(v4, v4)
        .unwrap()
        .replay_window(128)
        .is_ok());
    let mut state = handle
        .state()
        .add(v4, v4)
        .unwrap()
        .flags(XfrmStateFlags::Esn)
        .replay_window(64)
        .unwrap()
        .replay_inbound_seq((2u64 << 32) | 1)
        .replay_outbound_seq((4u64 << 32) | 3);
    let attrs = &state.message_mut().attributes;
    let esn = attrs
        .iter()
        .find_map(|attr| match attr {
            XfrmAttribute::ReplayEsnValue(esn) => Some(esn),
            _ => None,
        })
        .unwrap();
    assert_eq!(esn.replay_window, 64);
    assert_eq!((esn.seq, esn.seq_hi), (1, 2));
    assert_eq!((esn.oseq, esn.oseq_hi), (3, 4));
    let _ = XfrmSpdInfoAttribute::SpdHInfo(Default::default());
}

fn rust_sources() -> Vec<(std::path::PathBuf, String)> {
    fn collect(dir: &std::path::Path, paths: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read source directory") {
            let path = entry.expect("read source entry").path();
            if path.is_dir() {
                collect(&path, paths);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                paths.push(path);
            }
        }
    }

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    collect(&src, &mut paths);
    paths.sort();

    paths
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            (path, source)
        })
        .collect()
}

fn has_attribute_before(lines: &[&str], index: usize, attribute: &str) -> bool {
    for line in lines[..index].iter().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed == attribute {
            return true;
        }
        if trimmed.starts_with("pub ") || trimmed.ends_with('}') || trimmed.ends_with(';') {
            return false;
        }
    }
    false
}

#[test]
fn public_requests_are_must_use() {
    let mut missing = Vec::new();

    for (path, source) in rust_sources() {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("pub struct ") else {
                continue;
            };
            let name = rest
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if !name.ends_with("Request") || has_attribute_before(&lines, index, "#[must_use]") {
                continue;
            }
            missing.push(format!("{}:{} `{name}`", path.display(), index + 1));
        }
    }

    assert!(
        missing.is_empty(),
        "public request types must be `#[must_use]`: {:?}",
        missing
    );
}

#[test]
fn public_enums_are_non_exhaustive() {
    let mut missing = Vec::new();

    for (path, source) in rust_sources() {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("pub enum ") else {
                continue;
            };
            let name = rest
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if !has_attribute_before(&lines, index, "#[non_exhaustive]") {
                missing.push(format!("{}:{} `{name}`", path.display(), index + 1));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "public enums must be #[non_exhaustive]: {:?}",
        missing
    );
}

#[test]
fn internal_modules_are_not_exposed_as_pub_mod() {
    let public_modules: Vec<&str> = include_str!("../src/lib.rs")
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("pub mod "))
        .map(|module| module.trim_end_matches(';').trim())
        .collect();

    assert!(
        public_modules.is_empty(),
        "internal modules must stay private; re-export public items from the crate root: {:?}",
        public_modules
    );
}
