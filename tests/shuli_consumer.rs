// SPDX-License-Identifier: MIT

//! Request-building coverage for shuli's XFRM consumer use cases.

#![cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]

use std::net::{IpAddr, Ipv4Addr};

use xfrmnetlink::new_connection;
use xfrmnetlink::packet_xfrm::{
    XfrmAttribute, XfrmEncapType, XfrmIpProtocol, XfrmMode, XfrmPolicyAction, XfrmPolicyDirection,
    XfrmSaDirection, XfrmSelector, XfrmStateFlags, XfrmStateProtocol, XfrmUserTemplate,
};

#[tokio::test]
async fn builds_shuli_state_and_policy_requests() {
    let (_connection, handle, _) = new_connection().unwrap();
    let local = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let inner_local = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0));
    let inner_remote = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0));
    let key = vec![0x11u8; 36];

    let mut state = handle
        .state()
        .add(local, remote)
        .unwrap()
        .protocol(XfrmStateProtocol::Esp)
        .spi(0x5566_7788)
        .mode(XfrmMode::Tunnel)
        .reqid(7)
        .replay_window(64)
        .unwrap()
        .flags(XfrmStateFlags::Esn)
        .encryption_aead("rfc4106(gcm(aes))", &key, 128)
        .unwrap()
        .authentication_trunc("hmac(sha256)", &[0x22; 32], 128)
        .unwrap()
        .ifid(42)
        .encapsulation(XfrmEncapType::EspInUdp, 4500, 4500, Ipv4Addr::UNSPECIFIED)
        .mark(0x42, 0xff)
        .selector_addresses(inner_local, 24, inner_remote, 24)
        .unwrap()
        .selector_protocol(6u8)
        .selector_protocol_src_port_mask(1234, u16::MAX)
        .selector_protocol_dst_port_mask(443, 0)
        .time_limit(54, 60)
        .direction(XfrmSaDirection::Out);

    let msg = state.message_mut();
    assert_eq!(msg.user_sa_info.id.protocol, XfrmStateProtocol::Esp);
    assert_eq!(msg.user_sa_info.id.spi, 0x5566_7788);
    assert_eq!(msg.user_sa_info.mode, XfrmMode::Tunnel);
    assert_eq!(msg.user_sa_info.reqid, 7);
    assert_eq!(msg.user_sa_info.replay_window, 0);
    assert!(msg.user_sa_info.flags.contains(XfrmStateFlags::Esn));
    assert_eq!(msg.user_sa_info.selector.prefixlen_s, 24);
    assert_eq!(msg.user_sa_info.selector.prefixlen_d, 24);
    assert_eq!(
        msg.user_sa_info.selector.protocol,
        XfrmIpProtocol::from(6u8)
    );
    assert_eq!(msg.user_sa_info.selector.sport, 1234);
    assert_eq!(msg.user_sa_info.selector.sport_mask, u16::MAX);
    assert_eq!(msg.user_sa_info.selector.dport, 443);
    assert_eq!(msg.user_sa_info.selector.dport_mask, 0);
    assert_eq!(msg.user_sa_info.lifetime_cfg.soft_add_expires_seconds, 54);
    assert_eq!(msg.user_sa_info.lifetime_cfg.hard_add_expires_seconds, 60);

    let attrs = &msg.attributes;
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::ReplayEsnValue(esn) if esn.replay_window == 64
    )));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::EncryptionAlgAead(_))));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::AuthenticationAlgTrunc(_))));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::IfId(42))));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::EncapsulationTemplate(_))));
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::Mark(mark) if mark.value == 0x42 && mark.mask == 0xff
    )));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::SaDirection(XfrmSaDirection::Out))));

    let mut policy = handle
        .policy()
        .add(inner_local, 24, inner_remote, 24)
        .unwrap()
        .direction(XfrmPolicyDirection::Out)
        .action(XfrmPolicyAction::Allow)
        .priority(100)
        .ifid(42)
        .mark(0x42, 0xff)
        .add_state_template(local, remote, XfrmStateProtocol::Esp, XfrmMode::Tunnel, 7)
        .unwrap()
        .selector_protocol(6u8)
        .selector_protocol_src_port_mask(1234, 0)
        .selector_protocol_dst_port_mask(443, 0)
        .time_limit(54, 60);

    let msg = policy.message_mut();
    assert_eq!(msg.user_policy_info.direction, XfrmPolicyDirection::Out);
    assert_eq!(msg.user_policy_info.action, XfrmPolicyAction::Allow);
    assert_eq!(msg.user_policy_info.priority, 100);
    assert_eq!(
        msg.user_policy_info.lifetime_cfg.soft_add_expires_seconds,
        54
    );
    assert_eq!(
        msg.user_policy_info.lifetime_cfg.hard_add_expires_seconds,
        60
    );
    assert_eq!(msg.user_policy_info.selector.prefixlen_s, 24);
    assert_eq!(msg.user_policy_info.selector.prefixlen_d, 24);
    assert_eq!(msg.user_policy_info.selector.sport, 1234);
    assert_eq!(msg.user_policy_info.selector.sport_mask, 0);
    assert_eq!(msg.user_policy_info.selector.dport, 443);
    assert_eq!(msg.user_policy_info.selector.dport_mask, 0);

    let attrs = &msg.attributes;
    let template = XfrmUserTemplate::default()
        .with_source(local)
        .with_destination(remote)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_reqid(7);
    assert!(attrs.contains(&XfrmAttribute::Template(vec![template])));
    assert!(attrs
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::IfId(42))));
    assert!(attrs.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::Mark(mark) if mark.value == 0x42 && mark.mask == 0xff
    )));

    let mut delete = handle
        .policy()
        .delete(inner_local, 24, inner_remote, 24)
        .unwrap()
        .direction(XfrmPolicyDirection::In)
        .selector_protocol_src_port_mask(1234, 0)
        .selector_protocol_dst_port_mask(443, u16::MAX)
        .ifid(42)
        .mark(0x42, 0xff);
    let selector = &delete.message_mut().user_policy_id.selector;
    assert_eq!(selector.sport, 1234);
    assert_eq!(selector.sport_mask, 0);
    assert_eq!(selector.dport, 443);
    assert_eq!(selector.dport_mask, u16::MAX);
}

#[tokio::test]
async fn reuses_stored_selector_for_all_requests() {
    let (_connection, handle, _) = new_connection().unwrap();
    let local = Ipv4Addr::new(10, 1, 0, 0);
    let remote = Ipv4Addr::new(10, 2, 0, 0);
    let mut selector = XfrmSelector::new(local, 24, remote, 24)
        .unwrap()
        .with_protocol(6u8)
        .with_destination_port(443);
    selector.sport = 1024;
    selector.sport_mask = 0xfc00;

    let mut add = handle.policy().add_with_selector(selector).unwrap();
    assert_eq!(add.message_mut().user_policy_info.selector, selector);
    let mut update = handle.policy().update_with_selector(selector).unwrap();
    assert_eq!(update.message_mut().user_policy_info.selector, selector);
    let mut lookup = handle.policy().lookup_with_selector(selector).unwrap();
    assert_eq!(lookup.message_mut().user_policy_id.selector, selector);
    let mut delete = handle.policy().delete_with_selector(selector).unwrap();
    assert_eq!(delete.message_mut().user_policy_id.selector, selector);

    let mut state = handle
        .state()
        .add(local.into(), remote.into())
        .unwrap()
        .selector(selector)
        .unwrap();
    assert_eq!(state.message_mut().user_sa_info.selector, selector);
}
