// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;
use std::net::IpAddr;

use crate::{
    replace_attribute, security_context, selector, try_nl, validate_selector, Error, Handle,
};
use netlink_packet_core::{
    EncodeError, EncodeErrorKind, NetlinkMessage, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAddressFamily, XfrmAlg, XfrmAlgAead, XfrmAlgAuth, XfrmAttribute,
    XfrmEncapTmpl, XfrmEncapType, XfrmIpProtocol, XfrmMark, XfrmMessage, XfrmMode,
    XfrmOffloadFlags, XfrmReplay, XfrmReplayEsn, XfrmSaDirection, XfrmSaExtraFlags, XfrmSelector,
    XfrmStateFlags, XfrmStateModifyMessage, XfrmStateProtocol, XfrmUserOffloadDev, XfrmUserSaInfo,
};

/// A request to add or update xfrm state. This is equivalent to the `ip xfrm state add|update` commands.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct StateModifyRequest {
    handle: Handle,
    message: XfrmStateModifyMessage,
    update: bool,
    replay: ReplayConfig,
}

#[derive(Debug, Clone, Copy, Default)]
struct ReplayConfig {
    configured: bool,
    size: u32,
    inbound_seq: u64,
    outbound_seq: u64,
}

impl StateModifyRequest {
    pub(crate) fn new(
        handle: Handle,
        update: bool,
        src_addr: IpAddr,
        dst_addr: IpAddr,
    ) -> Result<Self, Error> {
        let user_sa_info = XfrmUserSaInfo::new(src_addr, dst_addr).map_err(Error::Encode)?;
        let message = XfrmStateModifyMessage::new(user_sa_info);

        Ok(StateModifyRequest {
            handle,
            message,
            update,
            replay: ReplayConfig::default(),
        })
    }

    /// Set the transform protocol of the state.
    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Self {
        self.message.user_sa_info.id.protocol = protocol.into();
        self
    }
    /// Set the security parameter index (`spi`) of the state.
    pub fn spi(mut self, spi: u32) -> Self {
        self.message.user_sa_info.id.spi = spi;
        self
    }

    /// Set the authentication algorithm (`XFRMA_ALG_AUTH`).
    ///
    /// Replaces any authentication or truncated authentication algorithm
    /// previously set on the request.
    pub fn authentication(mut self, alg_name: &str, key: &[u8]) -> Result<Self, Error> {
        let alg_auth = XfrmAlg::new(alg_name, key).map_err(Error::Encode)?;

        replace_attribute(
            &mut self.message.attributes,
            |attr| {
                matches!(
                    attr,
                    XfrmAttribute::AuthenticationAlg(_) | XfrmAttribute::AuthenticationAlgTrunc(_)
                )
            },
            XfrmAttribute::AuthenticationAlg(alg_auth),
        );
        Ok(self)
    }

    /// Set a truncated authentication algorithm
    /// (`XFRMA_ALG_AUTH_TRUNC`).
    ///
    /// `trunc_len` is the truncated integrity check value length in bits.
    /// Replaces any authentication or truncated authentication algorithm
    /// previously set on the request.
    pub fn authentication_trunc(
        mut self,
        alg_name: &str,
        key: &[u8],
        trunc_len: u32,
    ) -> Result<Self, Error> {
        let alg_auth = XfrmAlgAuth::new(alg_name, key, trunc_len).map_err(Error::Encode)?;

        replace_attribute(
            &mut self.message.attributes,
            |attr| {
                matches!(
                    attr,
                    XfrmAttribute::AuthenticationAlg(_) | XfrmAttribute::AuthenticationAlgTrunc(_)
                )
            },
            XfrmAttribute::AuthenticationAlgTrunc(alg_auth),
        );
        Ok(self)
    }

    /// Set the compression algorithm (`XFRMA_ALG_COMP`).
    pub fn compression(mut self, alg_name: &str) -> Result<Self, Error> {
        let alg_comp = XfrmAlg::new(alg_name, &[]).map_err(Error::Encode)?;

        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::CompressionAlg(_)),
            XfrmAttribute::CompressionAlg(alg_comp),
        );
        Ok(self)
    }

    /// Set the encryption algorithm (`XFRMA_ALG_CRYPT`).
    ///
    /// Replaces any encryption or AEAD algorithm previously set on the
    /// request.
    pub fn encryption(mut self, alg_name: &str, key: &[u8]) -> Result<Self, Error> {
        let alg_enc = XfrmAlg::new(alg_name, key).map_err(Error::Encode)?;

        replace_attribute(
            &mut self.message.attributes,
            |attr| {
                matches!(
                    attr,
                    XfrmAttribute::EncryptionAlg(_) | XfrmAttribute::EncryptionAlgAead(_)
                )
            },
            XfrmAttribute::EncryptionAlg(alg_enc),
        );
        Ok(self)
    }

    /// Set the AEAD encryption algorithm (`XFRMA_ALG_AEAD`).
    ///
    /// `icv_len` is the integrity check value length in bits. Replaces any
    /// encryption or AEAD algorithm previously set on the request.
    pub fn encryption_aead(
        mut self,
        alg_name: &str,
        key: &[u8],
        icv_len: u32,
    ) -> Result<Self, Error> {
        let alg_enc = XfrmAlgAead::new(alg_name, key, icv_len).map_err(Error::Encode)?;

        replace_attribute(
            &mut self.message.attributes,
            |attr| {
                matches!(
                    attr,
                    XfrmAttribute::EncryptionAlg(_) | XfrmAttribute::EncryptionAlgAead(_)
                )
            },
            XfrmAttribute::EncryptionAlgAead(alg_enc),
        );
        Ok(self)
    }

    /// Set the XFRM mode of the state.
    pub fn mode(mut self, mode: impl Into<XfrmMode>) -> Self {
        self.message.user_sa_info.mode = mode.into();
        self
    }
    /// Set the SA direction (`XFRMA_SA_DIR`).
    pub fn direction(mut self, direction: impl Into<XfrmSaDirection>) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::SaDirection(_)),
            XfrmAttribute::SaDirection(direction.into()),
        );
        self
    }
    /// Set the request ID (`reqid`) of the state.
    pub fn reqid(mut self, reqid: u32) -> Self {
        self.message.user_sa_info.reqid = reqid;
        self
    }
    /// Set the sequence number of the state.
    ///
    /// When adding a state to answer an acquire request, use
    /// [`AcquireNotification::seq`](crate::AcquireNotification::seq) to have
    /// the kernel drop the pending request.
    ///
    /// The iproute2 encoding and display of this field are uncertain; the
    /// value may be treated as big-endian or displayed in hexadecimal.
    pub fn seq(mut self, seq: u32) -> Self {
        self.message.user_sa_info.seq = seq;
        self
    }
    /// Set the state flags (`XfrmStateFlags`).
    ///
    /// When [`XfrmStateFlags::Esn`] is set, an existing replay window is
    /// converted to the extended sequence number form.
    pub fn flags(mut self, flags: XfrmStateFlags) -> Self {
        set_state_flags(&mut self.message, flags);
        self.apply_replay()
            .expect("replay window size is validated before storage");
        self
    }
    /// Set the extra state flags (`XFRMA_SA_EXTRA_FLAGS`).
    pub fn extra_flags(mut self, flags: XfrmSaExtraFlags) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::SaExtraFlags(_)),
            XfrmAttribute::SaExtraFlags(flags),
        );
        self
    }
    /// Set the SELinux security context (`XFRMA_SEC_CTX`).
    ///
    /// Returns an error if the context is longer than 255 bytes.
    pub fn security_context(mut self, secctx: &[u8]) -> Result<Self, Error> {
        let secctx = security_context(secctx)?;
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::SecurityContext(_)),
            XfrmAttribute::SecurityContext(secctx),
        );
        Ok(self)
    }
    /// Set the interface ID (`XFRMA_IF_ID`) the state is bound to.
    pub fn ifid(mut self, ifid: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::IfId(_)),
            XfrmAttribute::IfId(ifid),
        );
        self
    }
    /// Set the mark and mask (`XFRMA_MARK`) matched by the state.
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::Mark(_)),
            XfrmAttribute::Mark(XfrmMark::new(mark, mask)),
        );
        self
    }
    /// Set the output mark and mask (`XFRMA_SET_MARK` and
    /// `XFRMA_SET_MARK_MASK`) applied to packets processed by the state.
    ///
    /// A zero value removes the corresponding attribute.
    pub fn output_mark(mut self, mark: u32, mask: u32) -> Self {
        if mark > 0 {
            replace_attribute(
                &mut self.message.attributes,
                |attr| matches!(attr, XfrmAttribute::SetMark(_)),
                XfrmAttribute::SetMark(mark),
            );
        } else {
            self.message
                .attributes
                .retain(|attr| !matches!(attr, XfrmAttribute::SetMark(_)));
        }
        if mask > 0 {
            replace_attribute(
                &mut self.message.attributes,
                |attr| matches!(attr, XfrmAttribute::SetMarkMask(_)),
                XfrmAttribute::SetMarkMask(mask),
            );
        } else {
            self.message
                .attributes
                .retain(|attr| !matches!(attr, XfrmAttribute::SetMarkMask(_)));
        }
        self
    }
    /// Set the Traffic Flow Confidentiality padding length in bytes
    /// (`XFRMA_TFCPAD`).
    pub fn tfc_pad_length(mut self, len: u32) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::TfcPadding(_)),
            XfrmAttribute::TfcPadding(len),
        );
        self
    }

    /// Configure the replay window size in packets.
    ///
    /// The size must not exceed the kernel limit of 4096 packets for
    /// `XFRMA_REPLAY_ESN_VAL`. Legacy or ESN replay attributes are
    /// selected from the size, the sequence values, and
    /// [`XfrmStateFlags::Esn`].
    ///
    /// The legacy window holds up to 32 packets, so larger windows
    /// automatically use `XFRMA_REPLAY_ESN_VAL`. Despite its name, this does
    /// not enable extended sequence numbers: without
    /// [`XfrmStateFlags::Esn`], the kernel uses its bitmap mode
    /// (`XFRM_REPLAY_MODE_BMP`), which keeps 32-bit sequence numbers.
    ///
    /// The kernel accepts `XFRMA_REPLAY_ESN_VAL` for AH and ESP states only.
    /// It also reports the window size of such a state in this attribute,
    /// while `user_sa_info.replay_window` is zero.
    pub fn replay_window(mut self, size: u32) -> Result<Self, Error> {
        XfrmReplayEsn::new(size).map_err(Error::Encode)?;
        self.replay.configured = true;
        self.replay.size = size;
        self.apply_replay()?;
        Ok(self)
    }

    /// Set the highest received inbound sequence number for replay
    /// state.
    pub fn replay_inbound_seq(mut self, seq: u64) -> Self {
        self.replay.configured = true;
        self.replay.inbound_seq = seq;
        self.apply_replay()
            .expect("replay window size is validated before storage");
        self
    }

    /// Set the last outbound sequence number for replay state.
    pub fn replay_outbound_seq(mut self, seq: u64) -> Self {
        self.replay.configured = true;
        self.replay.outbound_seq = seq;
        self.apply_replay()
            .expect("replay window size is validated before storage");
        self
    }

    fn apply_replay(&mut self) -> Result<(), Error> {
        if !self.replay.configured {
            return Ok(());
        }
        set_replay_window(
            &mut self.message,
            self.replay.size,
            self.replay.inbound_seq,
            self.replay.outbound_seq,
        )
    }

    /// Set the soft and hard add lifetime limits in seconds.
    pub fn time_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_sa_info
            .lifetime_cfg
            .soft_add_expires_seconds = soft;
        self.message
            .user_sa_info
            .lifetime_cfg
            .hard_add_expires_seconds = hard;
        self
    }
    /// Set the soft and hard use lifetime limits in seconds.
    pub fn time_use_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_sa_info
            .lifetime_cfg
            .soft_use_expires_seconds = soft;
        self.message
            .user_sa_info
            .lifetime_cfg
            .hard_use_expires_seconds = hard;
        self
    }
    /// Set the soft and hard byte limits.
    pub fn byte_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_sa_info.lifetime_cfg.soft_byte_limit = soft;
        self.message.user_sa_info.lifetime_cfg.hard_byte_limit = hard;
        self
    }
    /// Set the soft and hard packet limits.
    pub fn packet_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_sa_info.lifetime_cfg.soft_packet_limit = soft;
        self.message.user_sa_info.lifetime_cfg.hard_packet_limit = hard;
        self
    }
    /// Set the whole selector, replacing everything set by the other selector
    /// methods.
    ///
    /// Use this to share one [`XfrmSelector`] with the policies, see
    /// [`PolicyHandle::add_with_selector`](crate::PolicyHandle::add_with_selector).
    /// If its address family is unspecified, the kernel uses the one of the
    /// state unless [`XfrmStateFlags::AfUnspec`] is set.
    ///
    /// Returns an error if the address family or a prefix length is invalid.
    pub fn selector(mut self, selector: XfrmSelector) -> Result<Self, Error> {
        if selector.family != XfrmAddressFamily::Unspec {
            validate_selector(selector)?;
        }
        self.message.user_sa_info.selector = selector;
        Ok(self)
    }
    /// Set the selector source and destination addresses and prefix
    /// lengths.
    ///
    /// Returns an error if the address families or prefix lengths are
    /// invalid.
    pub fn selector_addresses(
        mut self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<Self, Error> {
        selector(src_addr, src_prefix_len, dst_addr, dst_prefix_len)?;
        self.message.user_sa_info.selector = self
            .message
            .user_sa_info
            .selector
            .with_source_prefix(src_addr, src_prefix_len)
            .with_destination_prefix(dst_addr, dst_prefix_len);
        Ok(self)
    }
    /// Set the IP protocol matched by the selector.
    pub fn selector_protocol(mut self, proto: impl Into<XfrmIpProtocol>) -> Self {
        self.message.user_sa_info.selector.protocol = proto.into();
        self
    }
    /// Set the selector source port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_src_port(self, port: u16) -> Self {
        self.selector_protocol_src_port_mask(port, u16::MAX)
    }
    /// Set the selector source port and source port mask.
    pub fn selector_protocol_src_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_sa_info.selector.sport = port;
        self.message.user_sa_info.selector.sport_mask = mask;
        self
    }
    /// Set the selector destination port with a full (`u16::MAX`) mask.
    pub fn selector_protocol_dst_port(self, port: u16) -> Self {
        self.selector_protocol_dst_port_mask(port, u16::MAX)
    }
    /// Set the selector destination port and destination port mask.
    pub fn selector_protocol_dst_port_mask(mut self, port: u16, mask: u16) -> Self {
        self.message.user_sa_info.selector.dport = port;
        self.message.user_sa_info.selector.dport_mask = mask;
        self
    }
    /// Set the selector ICMP type and its full mask.
    pub fn selector_protocol_type(mut self, proto_type: u8) -> Self {
        self.message.user_sa_info.selector.sport = proto_type as u16;
        self.message.user_sa_info.selector.sport_mask = u16::MAX;
        self
    }
    /// Set the selector ICMP code and its full mask.
    pub fn selector_protocol_code(mut self, proto_code: u8) -> Self {
        self.message.user_sa_info.selector.dport = proto_code as u16;
        self.message.user_sa_info.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the selector GRE key, split across the source and destination
    /// port fields with full masks.
    pub fn selector_protocol_gre_key(mut self, gre_key: u32) -> Self {
        self.message.user_sa_info.selector.sport = (gre_key >> 16) as u16;
        self.message.user_sa_info.selector.sport_mask = u16::MAX;
        self.message.user_sa_info.selector.dport = (gre_key & 0xffff) as u16;
        self.message.user_sa_info.selector.dport_mask = u16::MAX;
        self
    }
    /// Set the interface index matched by the selector; zero matches any
    /// interface.
    pub fn selector_dev_id(mut self, id: u32) -> Self {
        self.message.user_sa_info.selector.ifindex = id as i32;
        self
    }

    /// Set the encapsulation template (`XFRMA_ENCAP`).
    pub fn encapsulation(
        mut self,
        encap_type: impl Into<XfrmEncapType>,
        src_port: u16,
        dst_port: u16,
        outside_addr: impl Into<IpAddr>,
    ) -> Self {
        let encap_tmpl = XfrmEncapTmpl::new(encap_type.into(), src_port, dst_port, outside_addr);

        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::EncapsulationTemplate(_)),
            XfrmAttribute::EncapsulationTemplate(encap_tmpl),
        );
        self
    }

    /// Set the care-of address (`XFRMA_COADDR`).
    ///
    /// This is only used by the routing protocols (route2 and hao).
    pub fn care_of_address(mut self, co_addr: IpAddr) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::CareOfAddress(_)),
            XfrmAttribute::CareOfAddress(XfrmAddress::from(co_addr)),
        );
        self
    }

    /// Set the offload device (`XFRMA_OFFLOAD_DEV`).
    ///
    /// `flags` selects IPv6 and/or inbound offload with
    /// [`XfrmOffloadFlags::Ipv6`] and [`XfrmOffloadFlags::Inbound`].
    pub fn offload_device(mut self, id: u32, flags: XfrmOffloadFlags) -> Self {
        replace_attribute(
            &mut self.message.attributes,
            |attr| matches!(attr, XfrmAttribute::OffloadDevice(_)),
            XfrmAttribute::OffloadDevice(XfrmUserOffloadDev::new(id as i32, flags)),
        );
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let StateModifyRequest {
            handle,
            message,
            update,
            replay: _,
        } = self;

        validate_state_message(&message)?;
        let req = request(message, update, true);

        let mut response = handle.request(req)?;

        while let Some(message) = response.next().await {
            try_nl!(message);
        }
        Ok(())
    }

    /// Send the request without waiting for an ACK response.
    ///
    /// This uses [`Handle::notify`] and does not track a response. Kernel
    /// errors are delivered to the connection's unsolicited message stream
    /// instead of being returned from this method. Use [`Self::execute`] when
    /// the caller needs to observe kernel errors.
    pub fn execute_noack(self) -> Result<(), Error> {
        let StateModifyRequest {
            handle,
            message,
            update,
            replay: _,
        } = self;

        validate_state_message(&message)?;
        let req = request(message, update, false);

        handle.notify(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    ///
    /// This is a raw escape hatch: mutations bypass the validating builder
    /// methods and may produce duplicate, invalid, or unprocessed attributes.
    /// Prefer the request builder methods when possible.
    pub fn message_mut(&mut self) -> &mut XfrmStateModifyMessage {
        &mut self.message
    }
}

fn request(
    message: XfrmStateModifyMessage,
    update: bool,
    ack: bool,
) -> NetlinkMessage<XfrmMessage> {
    let mut req = if update {
        NetlinkMessage::from(XfrmMessage::UpdateSa(message))
    } else {
        NetlinkMessage::from(XfrmMessage::NewSa(message))
    };
    let mut flags = if update {
        NLM_F_REQUEST | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL
    };
    if ack {
        flags |= NLM_F_ACK;
    }
    req.header.flags = flags;
    req
}

fn set_state_flags(message: &mut XfrmStateModifyMessage, flags: XfrmStateFlags) {
    message.user_sa_info.flags = flags;
    if flags.contains(XfrmStateFlags::Esn) {
        convert_replay_to_esn(message);
    }
}

fn convert_replay_to_esn(message: &mut XfrmStateModifyMessage) {
    if message
        .attributes
        .iter()
        .any(|attr| matches!(attr, XfrmAttribute::ReplayEsnValue(_)))
    {
        return;
    }

    let mut replay = None;
    message.attributes.retain(|attr| {
        if let XfrmAttribute::ReplayValue(value) = attr {
            replay = Some(*value);
            false
        } else {
            true
        }
    });

    let window = u32::from(message.user_sa_info.replay_window);
    if window == 0 && replay.is_none() {
        return;
    }
    let mut replay_esn = match XfrmReplayEsn::new(window) {
        Ok(replay_esn) => replay_esn,
        Err(_) => return,
    };
    if let Some(replay) = replay {
        replay_esn = replay_esn
            .with_outbound_sequence(u64::from(replay.oseq))
            .with_inbound_sequence(u64::from(replay.seq));
    }
    message.user_sa_info.replay_window = 0;
    message
        .attributes
        .push(XfrmAttribute::ReplayEsnValue(replay_esn));
}

fn validate_state_message(message: &XfrmStateModifyMessage) -> Result<(), Error> {
    if message.user_sa_info.flags.contains(XfrmStateFlags::Esn)
        && !message
            .attributes
            .iter()
            .any(|attr| matches!(attr, XfrmAttribute::ReplayEsnValue(_)))
    {
        return Err(Error::Encode(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            "XFRM state flag ESN requires a replay window",
        )));
    }
    Ok(())
}

fn set_replay_window(
    message: &mut XfrmStateModifyMessage,
    size: u32,
    inbound_seq: u64,
    outbound_seq: u64,
) -> Result<(), Error> {
    message.attributes.retain(|attr| {
        !matches!(
            attr,
            XfrmAttribute::ReplayValue(_) | XfrmAttribute::ReplayEsnValue(_)
        )
    });

    if size > u32::BITS
        || inbound_seq > u64::from(u32::MAX)
        || outbound_seq > u64::from(u32::MAX)
        || message.user_sa_info.flags.contains(XfrmStateFlags::Esn)
    {
        let replay_esn = XfrmReplayEsn::new(size)
            .map_err(Error::Encode)?
            .with_outbound_sequence(outbound_seq)
            .with_inbound_sequence(inbound_seq);
        message.user_sa_info.replay_window = 0;
        message
            .attributes
            .push(XfrmAttribute::ReplayEsnValue(replay_esn));
    } else {
        if inbound_seq != 0 || outbound_seq != 0 {
            let replay = XfrmReplay::new(outbound_seq as u32, inbound_seq as u32, 0);
            message.attributes.push(XfrmAttribute::ReplayValue(replay));
        }
        message.user_sa_info.replay_window = size as u8;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    };
    use netlink_packet_xfrm::{
        XfrmAttribute, XfrmMessage, XfrmReplayEsn, XfrmStateFlags, XfrmStateModifyMessage,
    };

    use super::{request, set_replay_window, set_state_flags, validate_state_message};

    fn esn_attr(message: &XfrmStateModifyMessage) -> Option<&XfrmReplayEsn> {
        message.attributes.iter().find_map(|attr| match attr {
            XfrmAttribute::ReplayEsnValue(esn) => Some(esn),
            _ => None,
        })
    }

    #[test]
    fn replay_window_before_esn_flag_is_converted() {
        let mut message = XfrmStateModifyMessage::default();
        set_replay_window(&mut message, 32, 5, 7).unwrap();
        assert_eq!(message.user_sa_info.replay_window, 32);
        assert!(message
            .attributes
            .iter()
            .any(|attr| matches!(attr, XfrmAttribute::ReplayValue(_))));

        set_state_flags(&mut message, XfrmStateFlags::Esn);
        assert_eq!(message.user_sa_info.replay_window, 0);
        assert!(!message
            .attributes
            .iter()
            .any(|attr| matches!(attr, XfrmAttribute::ReplayValue(_))));
        let esn = esn_attr(&message).unwrap();
        assert_eq!(esn.replay_window, 32);
        assert_eq!((esn.seq, esn.oseq), (5, 7));
    }

    #[test]
    fn esn_flag_before_replay_window_uses_esn() {
        let mut message = XfrmStateModifyMessage::default();
        set_state_flags(&mut message, XfrmStateFlags::Esn);
        set_replay_window(&mut message, 64, (2 << 32) | 1, (4 << 32) | 3).unwrap();
        let esn = esn_attr(&message).unwrap();
        assert_eq!(esn.replay_window, 64);
        assert_eq!(esn.bmp_len, 2);
        assert_eq!((esn.seq, esn.seq_hi), (1, 2));
        assert_eq!((esn.oseq, esn.oseq_hi), (3, 4));
    }

    #[test]
    fn high_sequence_bits_survive_later_esn_flag() {
        let mut message = XfrmStateModifyMessage::default();
        set_replay_window(&mut message, 32, (2 << 32) | 1, (4 << 32) | 3).unwrap();
        set_state_flags(&mut message, XfrmStateFlags::Esn);
        let esn = esn_attr(&message).unwrap();
        assert_eq!((esn.seq, esn.seq_hi), (1, 2));
        assert_eq!((esn.oseq, esn.oseq_hi), (3, 4));
    }

    #[test]
    fn large_replay_window_uses_esn_and_rejects_over_limit() {
        let mut message = XfrmStateModifyMessage::default();
        set_replay_window(&mut message, 128, 0, 0).unwrap();
        assert!(esn_attr(&message).is_some());
        assert!(set_replay_window(&mut message, 4097, 0, 0).is_err());
    }

    #[test]
    fn esn_flag_without_replay_window_is_rejected() {
        let mut message = XfrmStateModifyMessage::default();
        set_state_flags(&mut message, XfrmStateFlags::Esn);
        assert!(validate_state_message(&message).is_err());

        set_replay_window(&mut message, 32, 0, 0).unwrap();
        assert!(validate_state_message(&message).is_ok());
    }

    #[test]
    fn add_and_update_requests_set_expected_flags() {
        let add = request(XfrmStateModifyMessage::default(), false, true);
        let (header, payload) = add.into_parts();
        assert_eq!(
            header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert!(matches!(
            payload,
            NetlinkPayload::InnerMessage(XfrmMessage::NewSa(_))
        ));

        let update = request(XfrmStateModifyMessage::default(), true, true);
        let (header, payload) = update.into_parts();
        assert_eq!(header.flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE);
        assert!(matches!(
            payload,
            NetlinkPayload::InnerMessage(XfrmMessage::UpdateSa(_))
        ));
    }

    #[test]
    fn noack_requests_keep_create_and_replace_flags() {
        let add = request(XfrmStateModifyMessage::default(), false, false);
        assert_eq!(add.header.flags, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL);

        let update = request(XfrmStateModifyMessage::default(), true, false);
        assert_eq!(update.header.flags, NLM_F_REQUEST | NLM_F_REPLACE);
    }
}
