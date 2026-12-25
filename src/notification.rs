// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_xfrm::{
    XfrmAcquireMessage, XfrmAddress, XfrmAddressFamily, XfrmAttribute, XfrmExpireMessage, XfrmMark,
    XfrmMessage, XfrmMode, XfrmPolicyDirection, XfrmPolicyExpireMessage, XfrmReportMessage,
    XfrmSelector, XfrmStateProtocol, XfrmUserAcquire, XfrmUserTemplate,
};

/// A kernel notification with its addresses and attributes converted to typed
/// fields.
///
/// ```no_run
/// use futures::stream::StreamExt;
/// use xfrmnetlink::packet_xfrm::XfrmMessage;
/// use xfrmnetlink::proto::{NetlinkProtoError, NetlinkUnsolicitedStream};
/// use xfrmnetlink::Notification;
///
/// async fn watch(
///     mut messages: NetlinkUnsolicitedStream<XfrmMessage>,
/// ) -> Result<(), NetlinkProtoError> {
///     while let Some(message) = messages.next().await {
///         let (message, _) = message?;
///         match Notification::decode(&message) {
///             Some(Notification::Acquire(acquire)) => {
///                 println!("a state to {} is needed", acquire.destination)
///             }
///             Some(Notification::Expire(expire)) if expire.hard => {
///                 println!("the state to {} is gone", expire.destination)
///             }
///             Some(notification) => println!("{:?}", notification),
///             None => println!("not decoded: {:?}", message),
///         }
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notification {
    /// The kernel needs a state that does not exist (`XFRM_MSG_ACQUIRE`).
    Acquire(AcquireNotification),
    /// A state reached a lifetime limit (`XFRM_MSG_EXPIRE`).
    Expire(ExpireNotification),
    /// A policy reached a lifetime limit (`XFRM_MSG_POLEXPIRE`).
    PolicyExpire(PolicyExpireNotification),
    /// The kernel rejected a packet (`XFRM_MSG_REPORT`).
    Report(ReportNotification),
}

/// The kernel needs a state that does not exist (`XFRM_MSG_ACQUIRE`).
///
/// A packet matched a policy, but no state fits one of the policy's templates.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AcquireNotification {
    /// Source address of the requested state.
    pub source: IpAddr,
    /// Destination address of the requested state.
    pub destination: IpAddr,
    /// Protocol of the requested state.
    pub protocol: XfrmStateProtocol,
    /// SPI of the requested state, or zero if the template does not set one.
    pub spi: u32,
    /// Mode of the requested state.
    ///
    /// The kernel lists every template of the policy without telling which one
    /// needs the state. This is taken from the first one that fits the request.
    pub mode: XfrmMode,
    /// Request ID (`reqid`) of the requested state, taken from the same
    /// template as [`mode`](Self::mode).
    pub reqid: u32,
    /// Sequence number of the request.
    ///
    /// Set it with [`StateAllocSpiRequest::seq`] or
    /// [`StateModifyRequest::seq`] to have the kernel match the new state with
    /// this request.
    ///
    /// [`StateAllocSpiRequest::seq`]: crate::StateAllocSpiRequest::seq
    /// [`StateModifyRequest::seq`]: crate::StateModifyRequest::seq
    pub seq: u32,
    /// Selector describing the packet that triggered the request.
    ///
    /// Its address family differs from the one of the requested state when a
    /// tunnel carries the other IP version.
    pub selector: XfrmSelector,
    /// Source address of [`selector`](Self::selector).
    pub selector_source: IpAddr,
    /// Destination address of [`selector`](Self::selector).
    pub selector_destination: IpAddr,
    /// Index of the policy the packet matched.
    pub policy_index: u32,
    /// Interface ID (`XFRMA_IF_ID`) of the policy, if set.
    pub ifid: Option<u32>,
    /// Mark and mask (`XFRMA_MARK`) of the policy, if set.
    pub mark: Option<XfrmMark>,
}

/// A state reached a lifetime limit (`XFRM_MSG_EXPIRE`).
///
/// The kernel also reports a hard expiration when nobody answers an
/// [`AcquireNotification`] in time. The SPI is zero in that case, unless one
/// was already allocated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExpireNotification {
    /// Source address of the state.
    pub source: IpAddr,
    /// Destination address of the state.
    pub destination: IpAddr,
    /// Protocol of the state.
    pub protocol: XfrmStateProtocol,
    /// SPI of the state.
    pub spi: u32,
    /// Mode of the state.
    pub mode: XfrmMode,
    /// Request ID (`reqid`) of the state.
    pub reqid: u32,
    /// Whether the hard limit was reached and the kernel removed the state.
    ///
    /// The state remains in use after reaching the soft limit.
    pub hard: bool,
    /// Interface ID (`XFRMA_IF_ID`) of the state, if set.
    pub ifid: Option<u32>,
    /// Mark and mask (`XFRMA_MARK`) of the state, if set.
    pub mark: Option<XfrmMark>,
}

/// A policy reached a lifetime limit (`XFRM_MSG_POLEXPIRE`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyExpireNotification {
    /// Selector of the policy.
    pub selector: XfrmSelector,
    /// Source address of [`selector`](Self::selector).
    pub selector_source: IpAddr,
    /// Destination address of [`selector`](Self::selector).
    pub selector_destination: IpAddr,
    /// Direction of the policy.
    pub direction: XfrmPolicyDirection,
    /// Index of the policy.
    pub index: u32,
    /// Whether the hard limit was reached and the kernel removed the policy.
    ///
    /// The policy remains in use after reaching the soft limit.
    pub hard: bool,
    /// Interface ID (`XFRMA_IF_ID`) of the policy, if set.
    pub ifid: Option<u32>,
    /// Mark and mask (`XFRMA_MARK`) of the policy, if set.
    pub mark: Option<XfrmMark>,
}

/// The kernel rejected a packet (`XFRM_MSG_REPORT`).
///
/// The kernel uses this for IPv6 mobility only.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportNotification {
    /// Protocol that rejected the packet.
    pub protocol: XfrmStateProtocol,
    /// Selector describing the rejected packet.
    pub selector: XfrmSelector,
    /// Source address of [`selector`](Self::selector).
    pub selector_source: IpAddr,
    /// Destination address of [`selector`](Self::selector).
    pub selector_destination: IpAddr,
    /// Care-of address (`XFRMA_COADDR`) the packet was sent from, if reported.
    pub care_of_address: Option<IpAddr>,
}

impl Notification {
    /// Decode a message received on a connection joined to multicast groups.
    ///
    /// Returns `None` for all other messages, such as the remaining kinds of
    /// XFRM notifications or a netlink error. It also returns `None` if the
    /// addresses are neither IPv4 nor IPv6, or if an acquire request does not
    /// include its policy template.
    ///
    /// The message is only borrowed, so callers can still read details from it
    /// that are not part of the notification.
    pub fn decode(message: &NetlinkMessage<XfrmMessage>) -> Option<Self> {
        let NetlinkPayload::InnerMessage(message) = &message.payload else {
            return None;
        };
        match message {
            XfrmMessage::Acquire(message) => {
                AcquireNotification::decode(message).map(Self::Acquire)
            }
            XfrmMessage::Expire(message) => ExpireNotification::decode(message).map(Self::Expire),
            XfrmMessage::PolicyExpire(message) => {
                PolicyExpireNotification::decode(message).map(Self::PolicyExpire)
            }
            XfrmMessage::Report(message) => ReportNotification::decode(message).map(Self::Report),
            _ => None,
        }
    }
}

impl AcquireNotification {
    fn decode(message: &XfrmAcquireMessage) -> Option<Self> {
        let acquire = &message.acquire;
        let templates = message.attributes.iter().find_map(|attr| match attr {
            XfrmAttribute::Template(templates) => Some(templates),
            _ => None,
        })?;
        let (template, (source, destination)) = templates
            .iter()
            .find_map(|template| Some((template, requested_addresses(acquire, template)?)))?;
        let (selector_source, selector_destination) = selector_addresses(&acquire.selector)?;

        Some(Self {
            source,
            destination,
            protocol: acquire.id.protocol,
            spi: acquire.id.spi,
            mode: template.mode,
            reqid: template.reqid,
            seq: acquire.seq,
            selector: acquire.selector,
            selector_source,
            selector_destination,
            policy_index: acquire.policy.index,
            ifid: ifid(&message.attributes),
            mark: mark(&message.attributes),
        })
    }
}

impl ExpireNotification {
    fn decode(message: &XfrmExpireMessage) -> Option<Self> {
        let state = &message.expire.state;

        Some(Self {
            source: ip_addr(&state.saddr, state.family)?,
            destination: ip_addr(&state.id.daddr, state.family)?,
            protocol: state.id.protocol,
            spi: state.id.spi,
            mode: state.mode,
            reqid: state.reqid,
            hard: message.expire.hard,
            ifid: ifid(&message.attributes),
            mark: mark(&message.attributes),
        })
    }
}

impl PolicyExpireNotification {
    fn decode(message: &XfrmPolicyExpireMessage) -> Option<Self> {
        let policy = &message.expire.policy;
        let (selector_source, selector_destination) = selector_addresses(&policy.selector)?;

        Some(Self {
            selector: policy.selector,
            selector_source,
            selector_destination,
            direction: policy.direction,
            index: policy.index,
            hard: message.expire.hard,
            ifid: ifid(&message.attributes),
            mark: mark(&message.attributes),
        })
    }
}

impl ReportNotification {
    fn decode(message: &XfrmReportMessage) -> Option<Self> {
        let selector = message.report.selector;
        let (selector_source, selector_destination) = selector_addresses(&selector)?;
        let care_of_address = message.attributes.iter().find_map(|attr| match attr {
            XfrmAttribute::CareOfAddress(address) => ip_addr(address, selector.family),
            _ => None,
        });

        Some(Self {
            protocol: message.report.protocol,
            selector,
            selector_source,
            selector_destination,
            care_of_address,
        })
    }
}

/// Return the source and destination address of the requested state if it can
/// have been requested for `template`.
///
/// The request does not carry the address family of the state, which may differ
/// from the one of the packet. The kernel copies the rest of the state
/// identifier from the template and fills in the addresses left unspecified.
fn requested_addresses(
    acquire: &XfrmUserAcquire,
    template: &XfrmUserTemplate,
) -> Option<(IpAddr, IpAddr)> {
    let source = ip_addr(&acquire.saddr, template.family)?;
    let destination = ip_addr(&acquire.id.daddr, template.family)?;
    let template_source = ip_addr(&template.saddr, template.family)?;
    let template_destination = ip_addr(&template.id.daddr, template.family)?;

    let fits = template.id.protocol == acquire.id.protocol
        && template.id.spi == acquire.id.spi
        && template.aalgos == acquire.aalgos
        && template.ealgos == acquire.ealgos
        && template.calgos == acquire.calgos
        && (template_source.is_unspecified() || template_source == source)
        && (template_destination.is_unspecified() || template_destination == destination);
    fits.then_some((source, destination))
}

fn selector_addresses(selector: &XfrmSelector) -> Option<(IpAddr, IpAddr)> {
    Some((
        ip_addr(&selector.saddr, selector.family)?,
        ip_addr(&selector.daddr, selector.family)?,
    ))
}

fn ip_addr(address: &XfrmAddress, family: XfrmAddressFamily) -> Option<IpAddr> {
    match family {
        XfrmAddressFamily::Inet => Some(address.to_ipv4().into()),
        XfrmAddressFamily::Inet6 => Some(address.to_ipv6().into()),
        _ => None,
    }
}

fn ifid(attributes: &[XfrmAttribute]) -> Option<u32> {
    attributes.iter().find_map(|attr| match attr {
        XfrmAttribute::IfId(ifid) => Some(*ifid),
        _ => None,
    })
}

fn mark(attributes: &[XfrmAttribute]) -> Option<XfrmMark> {
    attributes.iter().find_map(|attr| match attr {
        XfrmAttribute::Mark(mark) => Some(*mark),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::{ErrorMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload};
    use netlink_packet_xfrm::{
        XfrmAcquireMessage, XfrmAddress, XfrmAddressFamily, XfrmAttribute, XfrmExpireMessage,
        XfrmMark, XfrmMessage, XfrmMode, XfrmPolicyDirection, XfrmPolicyExpireMessage,
        XfrmReportMessage, XfrmSelector, XfrmStateModifyMessage, XfrmStateProtocol,
        XfrmUserAcquire, XfrmUserExpire, XfrmUserPolicyExpire, XfrmUserPolicyInfo, XfrmUserReport,
        XfrmUserSaInfo, XfrmUserTemplate,
    };

    use super::Notification;

    const INNER_SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 23, 0, 1));
    const INNER_DST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 23, 0, 2));
    const OUTER_SRC: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    const OUTER_DST: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));

    fn decode(message: XfrmMessage) -> Option<Notification> {
        Notification::decode(&NetlinkMessage::from(message))
    }

    fn inner_selector() -> XfrmSelector {
        XfrmSelector::new(INNER_SRC, 32, INNER_DST, 32).unwrap()
    }

    fn template(protocol: XfrmStateProtocol, reqid: u32) -> XfrmUserTemplate {
        XfrmUserTemplate::default()
            .with_source(OUTER_SRC)
            .with_destination(OUTER_DST)
            .with_protocol(protocol)
            .with_mode(XfrmMode::Tunnel)
            .with_reqid(reqid)
    }

    /// An IPv4 packet that needs an ESP state between the IPv6 endpoints.
    fn acquire(templates: Vec<XfrmUserTemplate>) -> XfrmAcquireMessage {
        let mut acquire = XfrmUserAcquire::default();
        acquire.id.daddr = OUTER_DST.into();
        acquire.id.protocol = XfrmStateProtocol::Esp;
        acquire.saddr = OUTER_SRC.into();
        acquire.selector = inner_selector();
        acquire.policy.index = 9;
        acquire.aalgos = u32::MAX;
        acquire.ealgos = u32::MAX;
        acquire.calgos = u32::MAX;
        acquire.seq = 5;

        let mut message = XfrmAcquireMessage::new(acquire);
        message.attributes = vec![XfrmAttribute::Template(templates)];
        message
    }

    #[test]
    fn acquire_uses_the_family_and_reqid_of_the_requested_template() {
        let mut message = acquire(vec![
            template(XfrmStateProtocol::Comp, 1),
            template(XfrmStateProtocol::Esp, 2).with_destination(Ipv6Addr::LOCALHOST),
            template(XfrmStateProtocol::Esp, 3).with_source(Ipv6Addr::UNSPECIFIED),
        ]);
        message.attributes.push(XfrmAttribute::IfId(42));
        message
            .attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(1, 0xff)));

        let Some(Notification::Acquire(acquire)) = decode(XfrmMessage::Acquire(message)) else {
            panic!("expected an acquire notification");
        };
        assert_eq!(acquire.source, OUTER_SRC);
        assert_eq!(acquire.destination, OUTER_DST);
        assert_eq!(acquire.protocol, XfrmStateProtocol::Esp);
        assert_eq!(acquire.mode, XfrmMode::Tunnel);
        assert_eq!(acquire.reqid, 3);
        assert_eq!(acquire.seq, 5);
        assert_eq!(acquire.selector_source, INNER_SRC);
        assert_eq!(acquire.selector_destination, INNER_DST);
        assert_eq!(acquire.policy_index, 9);
        assert_eq!(acquire.ifid, Some(42));
        assert_eq!(acquire.mark, Some(XfrmMark::new(1, 0xff)));
    }

    #[test]
    fn acquire_needs_the_requested_template() {
        let other = template(XfrmStateProtocol::Ah, 1);
        assert_eq!(decode(XfrmMessage::Acquire(acquire(vec![other]))), None);

        let mut message = acquire(Vec::new());
        message.attributes.clear();
        assert_eq!(decode(XfrmMessage::Acquire(message)), None);
    }

    #[test]
    fn expire_identifies_the_state() {
        let mut state = XfrmUserSaInfo::new(OUTER_SRC, OUTER_DST).unwrap();
        state.id.protocol = XfrmStateProtocol::Esp;
        state.id.spi = 0x100;
        state.mode = XfrmMode::Tunnel;
        state.reqid = 7;
        // The selector of a state may be left without an address family.
        state.selector = XfrmSelector::default();

        let mut message = XfrmExpireMessage::new(XfrmUserExpire::new(state, true));
        message.attributes = vec![XfrmAttribute::IfId(42)];

        let Some(Notification::Expire(expire)) = decode(XfrmMessage::Expire(message)) else {
            panic!("expected an expire notification");
        };
        assert_eq!(expire.source, OUTER_SRC);
        assert_eq!(expire.destination, OUTER_DST);
        assert_eq!(expire.protocol, XfrmStateProtocol::Esp);
        assert_eq!(expire.spi, 0x100);
        assert_eq!(expire.mode, XfrmMode::Tunnel);
        assert_eq!(expire.reqid, 7);
        assert!(expire.hard);
        assert_eq!(expire.ifid, Some(42));
        assert_eq!(expire.mark, None);
    }

    #[test]
    fn policy_expire_identifies_the_policy() {
        let mut policy = XfrmUserPolicyInfo::default();
        policy.selector = inner_selector();
        policy.direction = XfrmPolicyDirection::Out;
        policy.index = 9;
        let message = XfrmPolicyExpireMessage::new(XfrmUserPolicyExpire::new(policy, false));

        let Some(Notification::PolicyExpire(expire)) = decode(XfrmMessage::PolicyExpire(message))
        else {
            panic!("expected a policy expire notification");
        };
        assert_eq!(expire.selector, policy.selector);
        assert_eq!(expire.selector_source, INNER_SRC);
        assert_eq!(expire.selector_destination, INNER_DST);
        assert_eq!(expire.direction, XfrmPolicyDirection::Out);
        assert_eq!(expire.index, 9);
        assert!(!expire.hard);
    }

    #[test]
    fn report_includes_the_care_of_address() {
        let care_of = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
        let selector = XfrmSelector::new(OUTER_SRC, 128, OUTER_DST, 128).unwrap();
        let mut message = XfrmReportMessage::new(XfrmUserReport::new(
            XfrmStateProtocol::DestinationOptions,
            selector,
        ));
        message.attributes = vec![XfrmAttribute::CareOfAddress(XfrmAddress::from(care_of))];

        let Some(Notification::Report(report)) = decode(XfrmMessage::Report(message)) else {
            panic!("expected a report notification");
        };
        assert_eq!(report.protocol, XfrmStateProtocol::DestinationOptions);
        assert_eq!(report.selector, selector);
        assert_eq!(report.selector_source, OUTER_SRC);
        assert_eq!(report.selector_destination, OUTER_DST);
        assert_eq!(report.care_of_address, Some(care_of.into()));
    }

    #[test]
    fn other_messages_are_not_decoded() {
        let mut state = XfrmUserSaInfo::new(OUTER_SRC, OUTER_DST).unwrap();
        state.family = XfrmAddressFamily::Unspec;
        let unknown_family = XfrmExpireMessage::new(XfrmUserExpire::new(state, true));
        assert_eq!(decode(XfrmMessage::Expire(unknown_family)), None);

        let new_state = XfrmMessage::NewSa(XfrmStateModifyMessage::default());
        assert_eq!(decode(new_state), None);

        let error = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::new(-22, Vec::new(), Vec::new())),
        );
        assert_eq!(Notification::decode(&error), None);
    }
}
