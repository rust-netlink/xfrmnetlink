# TODO

Remaining API, documentation, test, and release tasks before `1.0.0-rc1`.
The items below need a maintainer decision or are not finished yet.

## API decisions

- [ ] Decide whether policy dumps should expose userspace filters. The kernel
  ignores request selectors for `XFRM_MSG_GETPOLICY` dumps, so
  `PolicyDumpRequest` currently has no filter methods and returns every
  policy. If filters are added, follow rtnetlink's explicit userspace-only
  filter naming and document that they are not sent to the kernel.
- [ ] Decide how to expose the remaining netlink-packet-xfrm attributes and
  messages. Currently not exposed by the high-level API:
  - state: `XFRMA_SA_PCPU`, `XFRMA_NAT_KEEPALIVE_INTERVAL`,
    replay/expiry/mapping thresholds, `XFRMA_KMADDRESS`, and the IP-TFS
    attributes (`XFRMA_SA_DIR` is exposed through
    `StateModifyRequest::direction()`);
  - policy: `XfrmPolicyShare`, policy offload device, selector user ID;
  - monitor/control: async-event `GETAE`/`NEWAE`, `MIGRATE`,
    `MIGRATE_STATE`, and policy/state notification helpers.
- [ ] Decide whether dump streams should detect `NLM_F_DUMP_INTR` and report
  incomplete dumps, as `nl-macsec` does. Failed `NLMSG_DONE` replies are
  reported as `Error::NetlinkDumpError` now, while overruns and successful
  `Done` messages are treated as unexpected stream items.
- [ ] Decide whether XFRM needs a strict-check connection constructor
  (`NETLINK_GET_STRICT_CHK`) like rtnetlink. XFRM dump requests do not share
  rtnetlink's userspace dump-filter fallback, so this is currently omitted.

## Documentation

- [ ] Add rustdoc for the remaining public items, especially every request
  builder method, handle method, connection constructor, constant, and error
  variant. Enable `#![warn(missing_docs)]` once the backlog is complete.
- [ ] Add a crate-level, feature-gated usage example and consider compiling a
  README example as a doctest.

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
