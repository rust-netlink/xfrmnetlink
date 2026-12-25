# TODO

Remaining API, documentation, test, and release tasks before `1.0.0-rc1`.
The items below need a maintainer decision or are not finished yet.

## API decisions

- [ ] Decide how to represent a state lookup/delete identifier. The handle
  methods take `src_addr` and `dst_addr`, while the protocol and SPI are
  optional builder methods. The kernel requires a concrete protocol for
  `XFRM_MSG_GETSA`/`XFRM_MSG_DELSA`, and `XfrmStateProtocol::Unspec` is the
  default. Consider requiring the protocol and SPI in the handle method, or
  validating the combination before sending. Also decide whether
  `ipsec-any` should use `XfrmStateFilterProtocol::IpsecAny` or a named
  `XfrmStateProtocol` variant instead of `XfrmStateProtocol::Other(255)`.
- [ ] Decide whether policy dumps should expose userspace filters. The kernel
  ignores request selectors for `XFRM_MSG_GETPOLICY` dumps, so
  `PolicyDumpRequest` currently has no filter methods and returns every
  policy. If filters are added, follow rtnetlink's explicit userspace-only
  filter naming and document that they are not sent to the kernel.
- [ ] Decide whether to redesign the state replay-window builder. The current
  `replay_window(size, seq, seq_hi, offload_seq, offload_seq_hi)` takes five
  positional `u32` values and switches between legacy and ESN attributes
  based on the window size and flags. Builder ordering is handled now, but
  separate `replay_window`/replay sequence setters or a small configuration
  type would reduce argument-order mistakes. Also decide whether to reject
  `flag esn` when no replay window was configured, as iproute2 does.
- [ ] Decide how to expose the remaining netlink-packet-xfrm attributes and
  messages. Currently not exposed by the high-level API:
  - state: `XFRMA_SA_DIR`, `XFRMA_SA_PCPU`,
    `XFRMA_NAT_KEEPALIVE_INTERVAL`, replay/expiry/mapping thresholds,
    `XFRMA_KMADDRESS`, and the IP-TFS attributes;
  - policy: `XfrmPolicyShare`, policy offload device, selector user ID;
  - monitor/control: async-event `GETAE`/`NEWAE`, `MIGRATE`,
    `MIGRATE_STATE`, and policy/state notification helpers.
- [ ] Decide whether request setters for single-valued attributes
  (`ptype`, `ifid`, `mark`, `security_context`, `extra_flags`, ...) should
  replace an existing attribute. The dump filters and SPD thresholds already
  replace earlier values, but most request setters currently append, so
  calling the same setter twice sends duplicate attributes.
- [ ] Decide whether `execute_noack()` should remain part of the public
  request API. It now uses `Handle::notify()` and does not track a response,
  so kernel errors are delivered to the unsolicited stream instead. Document
  that behavior or remove the helper in favor of `Handle::notify()`.
- [ ] Decide whether to keep the single `Error` enum or move to a structured
  error kind like `nl-fou`/`nl-macsec`. In particular, decide whether kernel
  `ESRCH`/`ENOENT` replies should be classified as not-found and whether
  `NetlinkDumpError(i32)` should expose an OS error/errno instead of the raw
  dump code. Also decide whether `RequestFailed` (no reply to a single-value
  query) needs a distinct, documented meaning.
- [ ] Decide whether dump streams should detect `NLM_F_DUMP_INTR` and report
  incomplete dumps, as `nl-macsec` does. Failed `NLMSG_DONE` replies are
  reported as `Error::NetlinkDumpError` now, while overruns and successful
  `Done` messages are treated as unexpected stream items.
- [ ] Decide whether XFRM needs a strict-check connection constructor
  (`NETLINK_GET_STRICT_CHK`) like rtnetlink. XFRM dump requests do not share
  rtnetlink's userspace dump-filter fallback, so this is currently omitted.
- [ ] Decide whether `StateModifyRequest` should expose a typed direction
  method and whether the policy/state handle method names should stay
  `lookup()`/`dump()` (matching rtnetlink) or use iproute2's `get`/`list`
  terminology anywhere in the public API.

## Documentation

- [ ] Add rustdoc for the remaining public items, especially every request
  builder method, handle method, connection constructor, constant, and error
  variant. Enable `#![warn(missing_docs)]` once the backlog is complete.
- [ ] Add a crate-level, feature-gated usage example and consider compiling a
  README example as a doctest.
- [ ] Document the `Handle::notify()` / `execute_noack()` unsolicited-stream
  behavior and the `Handle::closed()` lifecycle contract.
- [ ] Document that request `message_mut()` is a raw escape hatch whose
  mutations bypass the validating builder methods.

## Tests

- [ ] Add privileged kernel integration tests under the `test_as_root`
  feature for state and policy add/update/lookup/dump/delete/flush, allocspi,
  default policy actions, SPD/SAD counters, and multicast notifications.
- [ ] Add a runtime-agnostic example or test that exercises
  `new_connection_with_socket()` / `from_socket()` with the
  `async_io_socket` feature.
- [ ] Add tests for connection multicast group setup and `Handle::closed()`
  lifecycle behavior.
- [ ] Consider adding a public API snapshot/tool like rtnetlink's
  `tools/public-api.txt` in addition to the invariant tests in
  `tests/api_surface.rs`.

## Release

- [ ] Bump the package version to `1.0.0-rc1` and write the `CHANGELOG` entry
  covering the 1.0 API changes: upstream crate re-exports, shared handles,
  typed errors, typed flag arguments, `async_io_socket` feature rename,
  lookup/dump API alignment, validating builders, and the new connection
  constructors.
- [ ] Refresh the README for the 1.0 API and examples.
- [ ] Expand CI to cover `--all-targets`, Clippy with `-D warnings`, rustdoc
  (`cargo doc --no-deps`), and the async-io feature matrix.
