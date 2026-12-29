# xfrmnetlink

Manipulate Linux IPsec tunnels via netlink.

This crate provides methods to manipulate IPsec tunnel resources (policies,
SAs) by sending and receiving netlink protocol messages. See the `examples/`
directory for programs that demonstrate rough equivalents to the iproute2
suite of xfrm tools.

## Upstream crate re-exports

The `packet_core`, `packet_xfrm`, `proto` and `sys` modules re-export the
upstream crates whose types are part of this crate's public API.

## Dump consistency

State and policy dump request streams check every reply header for
`NLM_F_DUMP_INTR` and report `NLMSG_OVERRUN` replies as
[`ErrorKind::IncompleteDump`]. Because the kernel may set `NLM_F_DUMP_INTR` only
on the final `NLMSG_DONE` message, entries can be yielded before the error.
Discard entries from a stream that yields [`ErrorKind::IncompleteDump`] and
retry the dump.

## Usage

The connection constructors are available with the `tokio_socket` feature
(enabled by default) or the `async_io_socket` feature. This example uses the
default Tokio socket and requires root privileges to add an XFRM state:

```rust,no_run
use std::net::{IpAddr, Ipv4Addr};

use xfrmnetlink::packet_xfrm::{XfrmMode, XfrmStateProtocol};

#[cfg(feature = "tokio_socket")]
#[tokio::main]
async fn main() -> Result<(), xfrmnetlink::XfrmError> {
    use xfrmnetlink::new_connection;

    let (connection, handle, _) = new_connection().unwrap();
    tokio::spawn(connection);

    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    handle
        .state()
        .add(src, dst)?
        .protocol(XfrmStateProtocol::Esp)
        .spi(0x100)
        .mode(XfrmMode::Tunnel)
        .encryption("cbc(aes)", &[0x11; 16])?
        .authentication("hmac(sha256)", &[0x22; 32])?
        .execute()
        .await?;

    Ok(())
}

#[cfg(not(feature = "tokio_socket"))]
fn main() {}
```
