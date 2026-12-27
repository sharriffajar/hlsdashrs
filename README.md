# hlsdashrs

Clean-room, zero-dependency pure-Rust HLS (RFC 8216) and DASH (ISO/IEC 23009-1) playlist/manifest parser, validator, and packager (`proto-hls-dash` target).

Dual-licensed under `MIT OR Apache-2.0`.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `crates/hlsdashrs-core` | `#![forbid(unsafe_code)]`, zero external crates. HLS parser/writer/`HlsPackager`, hardened minimal XML parser, DASH MPD parser/writer/`DashPackager`, ISO-8601 durations, URL template expansion, validation. |
| `crates/hlsdashrs` | `#![forbid(unsafe_code)]` high-level Rust API (`inspect_manifest`, `summarize`, zero-dep JSON summary). |
| `crates/hlsdashrs-capi` | `cdylib`-only C ABI shared library (`SONAME libhlsdashrs.so.0`), 18 locked `hlsdashrs_*` symbols with `catch_unwind` and null guards. Header at `crates/hlsdashrs-capi/include/hlsdashrs.h`. |
| `crates/hlsdashrs-diff-test` | Real-corpus parity harness against local `ffmpeg` / `ffprobe` 6.1.1 (`-f hls` TS, `-f hls` fMP4, `-f dash`) plus throughput benchmarks and automatic `/tmp` cleanup. |
| `crates/hlsdashrs-web` | Minimal `wasm32-unknown-unknown` WASM inspector/validator built to `web/hlsdashrs_web.wasm` (234 KiB) with an obsidian `#070709` UI at `web/index.html`. |

## Honest Scope

Supported:
- HLS (RFC 8216): master playlists (`EXT-X-STREAM-INF`, `EXT-X-MEDIA`, `EXT-X-I-FRAME-STREAM-INF`, `BANDWIDTH`, `RESOLUTION`, `CODECS`, `FRAME-RATE`, `AUDIO`, `SUBTITLES`), media playlists (`EXT-X-VERSION`, `EXT-X-TARGETDURATION`, `EXT-X-MEDIA-SEQUENCE`, `EXT-X-DISCONTINUITY-SEQUENCE`, `EXT-X-PLAYLIST-TYPE`, `EXTINF`, `EXT-X-BYTERANGE`, `EXT-X-DISCONTINUITY`, `EXT-X-MAP`, `EXT-X-KEY`, `EXT-X-ENDLIST`, `EXT-X-GAP`, `EXT-X-PROGRAM-DATE-TIME`), LL-HLS metadata (`EXT-X-SERVER-CONTROL`, `EXT-X-PART-INF`, `EXT-X-PART`).
- Quoted-string HLS attribute parser preserving commas and escaped characters inside quotes.
- `HlsPackager` for VOD and rolling-window live playlist emission.
- DASH (ISO/IEC 23009-1): hardened XML parser supporting `MPD`, `Period`, `AdaptationSet`, `Representation`, `BaseURL`, `SegmentTemplate`, `SegmentTimeline` (`<S t d r/>`), `SegmentList`, `ContentProtection`.
- ISO-8601 duration parsing (`PT1H2M3.5S` -> `f64` seconds) and formatting.
- Segment URL template expansion (`$RepresentationID$`, `$Number$`, `$Number%05d$`, `$Time$`, `$Bandwidth$`, `$SubNumber$`, `$$`).
- `DashPackager` for static (VOD) and dynamic (live) MPD XML emission.
- Security hardening: rejects `<!DOCTYPE` / `<!ENTITY` (anti-billion-laughs), enforces nesting depth, node count, attribute count, input byte size, decoded byte size, and timeline expansion caps.

Not yet implemented:
- Media segment demuxing or transcoding (manifest layer only).
- Full XSD schema validation or XML namespaces beyond local-name matching and `cenc:default_KID`.
- HLS `EXT-X-DATERANGE` / `EXT-X-RENDITION-REPORT` / delta update skipping logic.
- DASH `SegmentBase` index-range parsing or multi-period live sliding-window `DashPackager` helpers.
- Negative `SegmentTimeline` repeat (`r="-1"`) expansion without period duration.

## Verification & Parity (FFmpeg 6.1.1)

Verified on Linux x86_64 (`rustc 1.101.0`, `ffmpeg 6.1.1-3ubuntu5`):
- `ffprobe` source: `6.000s`, `320x240`
- HLS TS + master (`-f hls`): `variants=1`, `segments=3`, `dur=6.000s`, `res=["320x240"]`, `codecs=["avc1.42c00d,mp4a.40.2"]`, round-trip PASS
- HLS fMP4 (`-f hls -hls_segment_type fmp4`): `segments=3`, `map=Some("init.mp4")`, `dur=6.000s`, PASS
- DASH MPD (`-f dash -use_template 1 -use_timeline 1`): `reps=2`, `segments=6`, `expanded_on_disk=6`, `dur=6.000s`, `res=["320x240"]`, `codecs=["avc1.42c00d", "mp4a.40.2"]`, round-trip PASS
- Hardening fuzz suite (`crates/hlsdashrs-core/tests/fuzz.rs`): `30,000` malformed iterations, `0` panics, `0` hangs.

## Benchmarks (Release)

Measured via `cargo run --release -p hlsdashrs-diff-test`:

| Workload | Payload | Throughput (manifests/s) | Throughput (MiB/s) |
| --- | ---: | ---: | ---: |
| `hls_master` | 121 B | 668,854 | 77.18 |
| `hls_media_ts` | 200 B | 754,787 | 143.96 |
| `hls_media_fmp4` | 229 B | 466,524 | 101.88 |
| `dash_mpd` | 1,931 B | 31,813 | 58.59 |
| `hls_1000_segs` | 31,064 B | 2,641 | 78.24 |

## C ABI & WASM

- Shared library: `target/release/libhlsdashrs.so` (`SONAME libhlsdashrs.so.0`, 18 exported `hlsdashrs_*` symbols, `DT_NEEDED`: `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`).
- WASM module: `web/hlsdashrs_web.wasm` (234 KiB, built with `--target wasm32-unknown-unknown --release`).
- Inspector UI: `web/index.html` (serve `web/` over HTTP so `fetch('./hlsdashrs_web.wasm')` succeeds).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
cargo run --release -p hlsdashrs-diff-test
cargo build -p hlsdashrs-web --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/hlsdashrs_web.wasm web/hlsdashrs_web.wasm
```
