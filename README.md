# nostr+c

Minimal Nostr relay library in C, one file per
responsibility. The shared library is `libnostrc.so` (no
`+` in the library name): yyjson, libsecp256k1 and LevelDB
are linked into it statically, so it is a single `.so`
with everything inside. The relay binary is `nostrc`.

Implemented NIPs (only these): 1, 9, 11, 17, 24, 30, 38,
40, 45, 46, 58, 59, 62, 65, 66, 70, 77, 78.

NIP-65 relay lists (kind 10002, `r` tags with optional
read/write markers) and NIP-66 relay discovery and
monitor announcements (kinds 30166/10166) are validated
on insert and stored with replaceable/addressable
semantics.

## Build

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j
    ./build/nostrc 7777 ./data

## Architecture

Connections are data, never a thread each. Work moves
through a staged pipeline, and every stage's thread count
is configurable:

- **net** threads run the platform event loop (epoll on
  Linux/Android) accepting and reading sockets.
- **verify** threads parse EVENTs and check id hash and
  Schnorr signature. This is the CPU-heavy stage.
- **write** threads group-commit verified events to the
  store, then fan out and send OKs.
- **query** threads run REQ/COUNT/NEG and assemble JSON
  answers.
- **fanout** threads append subscription deliveries,
  partitioned by connection so per-conn order holds.

A per-connection sequencer releases jobs in message
order, so parallelism across connections never reorders
one client's EVENT -> REQ or OK stream.

Defaults:

    [threads]
    net = 2
    verify = 4
    write = 1
    query = 2
    fanout = 2

Set them in `relay.toml` (see `relay.toml.example`), with
`--net-threads`, `--verify-threads`, `--write-threads`,
`--query-threads` and `--fanout-threads` flags, or with
the `NOSTRC_NET_THREADS`, `NOSTRC_VERIFY_THREADS`,
`NOSTRC_WRITE_THREADS`, `NOSTRC_QUERY_THREADS` and
`NOSTRC_FANOUT_THREADS`
environment variables. One writer is the default on
purpose: a single LevelDB serializes inserts internally,
so extra writers only parallelize fanout/OK work.

## Layout

- `src/net.h` platform network interface
- `src/net_linux.c` epoll backend (implemented)
- `src/net_windows.c` WSAPoll backend (implemented)
- `src/compat.h` POSIX/Winsock portability layer
- `src/net_macos.c` kqueue backend (specification only)
- `src/config.c` thread-count configuration
- `src/pipeline.h` verify/write/query pipeline contract
- `src/ws.c` WebSocket handshake and frames
- `src/event.c` event parsing, id and signature checks
- `src/store.c` LevelDB store, indexes, counters, metadata
- `src/filter.c` NIP-01 filters
- `src/query.c` REQ execution
- `src/count.c` NIP-45 COUNT
- `src/neg.c` NIP-77 negentropy
- `src/server.c` net loops, connection lifecycle
- `src/relay.c` dispatch, sequencer, pool workers, fanout

Linux/Android (epoll) and Windows (WSAPoll, MinGW) are
implemented and built in CI with unit and WebSocket
integration tests. The macOS kqueue backend is a
specification file with the same contract; it fails the
build loudly until implemented and tested there.

## Storage notes

Raw event JSON is stored once, in a covering created-at
index. Metadata, counters and index vectors (all, tag,
kind, author, author+kind) live in RAM, maintained on
insert and rebuilt at open. Each vector is two
newest-first runs (a main run plus a small sorted tail
merged into it), and REQ merges the smallest candidate
index directly from RAM; LevelDB is touched only on a
raw-cache miss. A bounded 128 MB RAM raw cache serves
hot REQ answers; REQ replies go out with batched
`writev` over pinned cache entries, with no user-space
copies on a cache hit.

## Benchmark

Local VM (shared, 1.5 CPU), 100k-event dataset, 8 load
connections, default threads (net=2, verify=4, write=1,
query=2, fanout=2): ingest ~11.4k events/s, latest_100
~11-12k queries/s warm, time_window ~1.4k queries/s,
fanout 1,000 subscribers at 2,000 events/s with zero
missed deliveries, 184 MB on disk after ingest.
`libnostrc.so` is about 2.0 MB; most of it is
libsecp256k1 precomputed tables.

## CI

GitHub Actions builds and tests Linux and Windows, and
cross-builds Android (arm64-v8a, armeabi-v7a, x86_64)
with the NDK and `ANDROID_STL=c++_static`: LevelDB's C++
runtime is embedded in `libnostrc.so`, so the library
does not depend on `libc++_shared.so` on the device.
Linux currently uses system libc/libstdc++.

## License

MIT. Bundled at build time: yyjson (MIT), libsecp256k1
(MIT), LevelDB (BSD-3).
