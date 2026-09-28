# Third-party notices

The client fingerprint of this fork (`h3/src/fingerprint`) contains code
ported from two HTTP/3 implementations, so that it behaves exactly like them
on the wire. The ported code remains under the terms of the originals; the
full licence texts are in the `licenses` directory. Each ported file names
its sources in a header.

## quiche (Chromium)

Source: <https://github.com/google/quiche>, revision
`2c4a124642f095f995cd2e9e2fe10decc08df662` (as shipped in Chrome 153).

Copyright (c) 2013 to 2024 The Chromium Authors. All rights reserved.
Licensed under the BSD-3-Clause licence: `licenses/quiche-LICENSE`.

| File in this repository | Ported from |
|---|---|
| `h3/src/fingerprint/chromium.rs` | `quiche/quic/core/qpack/qpack_encoder.cc`, `qpack_header_table.cc`, `new_qpack_blocking_manager.cc`, `value_splitting_header_list.cc` |
| `h3/src/fingerprint/decoder.rs` | `quiche/quic/core/qpack/qpack_decoder.cc`, `qpack_required_insert_count.cc` |
| `h3/src/fingerprint/priority.rs` | `quiche/quic/core/quic_stream_priority.cc` |
| `h3/src/fingerprint/state.rs` | `quiche/quic/core/http/quic_spdy_session.cc`, `quic_spdy_stream.cc` |
| `h3/src/fingerprint/wire.rs` | `quiche/quic/core/http/http_encoder.cc` |

## neqo (Mozilla)

Source: <https://github.com/mozilla/neqo>, v0.30.1, commit
`e2a2a7459b8b51778b50209251a61fc5ca020893` (as shipped in Firefox 156).

Copyright (c) 2019 Mozilla Foundation. Licensed under the Apache License,
Version 2.0 or the MIT licence, at your option; this fork uses it under the
MIT licence. Both texts: `licenses/neqo-LICENSE-MIT`,
`licenses/neqo-LICENSE-APACHE`.

| File in this repository | Ported from |
|---|---|
| `h3/src/fingerprint/neqo.rs` | `neqo-qpack/src/encoder.rs`, `table.rs`, `header_block.rs` |
| `h3/src/fingerprint/decoder.rs` | `neqo-qpack/src/decoder.rs` |
| `h3/src/fingerprint/state.rs` | `neqo-http3/src/connection.rs` |
| `h3/src/fingerprint/wire.rs` | `neqo-http3/src/frames/hframe.rs` |
