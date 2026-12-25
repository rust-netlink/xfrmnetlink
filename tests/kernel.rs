// SPDX-License-Identifier: MIT

//! Tests against the running kernel.
//!
//! They have to create a network namespace and are ignored unless the
//! `test_as_root` feature is enabled. Run them as root or in a user namespace:
//!
//! ```text
//! unshare -r cargo test --features test_as_root --test kernel
//! ```

#![cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use futures::TryStreamExt;
use xfrmnetlink::new_connection;
use xfrmnetlink::packet_xfrm::{XfrmAttribute, XfrmMode, XfrmStateFlags, XfrmStateProtocol};

/// Move the current thread to its own network namespace, to neither depend on
/// nor change the XFRM configuration of the host.
fn enter_new_netns() {
    // SAFETY: `unshare` does not access any memory of the caller.
    let ret = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(ret, 0, "unshare: {}", io::Error::last_os_error());
}

#[tokio::test]
#[cfg_attr(
    not(feature = "test_as_root"),
    ignore = "requires the test_as_root feature"
)]
async fn large_replay_window_does_not_enable_esn() {
    enter_new_netns();
    let (connection, handle, _) = new_connection().unwrap();
    tokio::spawn(connection);

    let src = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
    let dst = IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
    let spi = 0x100;
    handle
        .state()
        .add(src, dst)
        .unwrap()
        .protocol(XfrmStateProtocol::Esp)
        .spi(spi)
        .mode(XfrmMode::Tunnel)
        .replay_window(512)
        .unwrap()
        .encryption_aead("rfc4106(gcm(aes))", &[0x11; 20], 128)
        .unwrap()
        .execute()
        .await
        .unwrap();

    let state = handle
        .state()
        .lookup(src, dst, XfrmStateProtocol::Esp, spi)
        .unwrap()
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();

    assert!(!state.user_sa_info.flags.contains(XfrmStateFlags::Esn));
    assert_eq!(state.user_sa_info.replay_window, 0);
    let replay = state
        .attributes
        .iter()
        .find_map(|attr| match attr {
            XfrmAttribute::ReplayEsnValue(replay) => Some(replay),
            _ => None,
        })
        .unwrap();
    assert_eq!(replay.replay_window, 512);
    assert_eq!(replay.bmp_len, 16);
}
