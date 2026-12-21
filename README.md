# nostr+c

Minimal Nostr relay library in C, one file per
responsibility. The shared library is `libnostrc.so` (no
`+` in the library name): yyjson and libsecp256k1 are
linked into it statically, so it is a single `.so` with
everything inside. Storage is an append-only log file
mapped into memory (mmap on Linux/Android,
CreateFileMapping on Windows); there is no database
engine dependency. The relay binary is `nostrc`.

Implemented NIPs (only these): 1, 2, 3, 4, 5, 7, 8, 9, 10,
11, 12, 13, 14, 15, 16, 17, 18, 20, 22, 23, 24, 25, 26, 27,
28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 42, 43, 45,
46, 47, 48, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61,
62, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 75, 77, 78, 82,
84, 85, 86, 87, 88, 89, 90, 92, 94, 96, 98, 99, plus the
lettered extensions 5A, 7D, A0, A3, A4, B0, B7, C0, C7, CC,
CD and F4 (declared in NIP-11 as
`supported_nip_extensions`).

Proof of work (NIP-13) is off by default; set
`NOSTRC_MIN_POW` to the minimum leading zero bits required
in event ids and it is enforced (committed difficulty in
the `nonce` tag included) and reported as
`limitation.min_pow_difficulty` in NIP-11. Delegated
events (NIP-26) are verified on insert, and `search`
filters (NIP-50) match every term case-insensitively and
rank by term occurrences.

The management RPC endpoint accepts POSTs with
`Content-Type: application/nostr+json+rpc` authorized by a
NIP-98 kind 27235 token (exact URL, method and payload
hash, one minute old at most) from a pubkey listed in
`NOSTRC_ADMINS` (comma/space separated hex). It serves the
NIP-86 management methods (`supportedmethods` lists them):
ban/allow lists for pubkeys, events, kinds and IPs, relay
name/description/icon, and members/roles/invite claims.
State persists in `management.tsv` in the data directory.
The relay has its own identity key (`NOSTRC_RELAY_KEY` hex,
else `<data_dir>/relay.key`, created mode 0600): it signs
the NIP-43 member list (13534), role definitions (33534),
join/leave notices (8000/8001) and ephemeral invites
(28935, minted when a client asks for that kind; join with
kind 28934 and the claim, leave with 28936). Cashu
wallet/nutzap (NIP-60/61),
ecash mint discovery (NIP-87), data vending machines
(NIP-90) and HTTP file storage server lists (NIP-96) are
shape-validated on insert like the other kinds, as are
proxy tags (NIP-48), static sites (5A), forum threads
(7D), voice messages (A0), payment targets (A3), public
messages (A4), web bookmarks (B0), Blossom server lists
(B7), code snippets (C0), chat messages (C7), geocaching
(CC, embedded verification events included), slash
commands (CD) and podcasts (F4).

Relay-based groups (NIP-29) work end to end: create-group
(9007) makes the creator admin and the relay signs the
metadata/admins/members/roles lists (39000-39003);
moderation 9000-9006 and 9008/9009, join/leave 9021/9022,
single-use invite codes (never stored, so they cannot be
read back), restricted groups only accept member content,
private groups only serve members who authenticated, and
delete-group purges the group's events. Group state
persists in `groups.tsv` in the data directory.

Private kinds (4, 1059/21059, 78/30078, 31234/1234/10013,
24133, 23194-23197) are only served to their authenticated
owner/recipient (NIP-42 AUTH); asking for them
unauthenticated gets a challenge and an `auth-required`
CLOSED, and protected events (NIP-70) and app data/drafts
only enter from their authenticated author. The
`private_events` option below can turn that gate off.

NIP-65 relay lists (kind 10002, `r` tags with optional
read/write markers) and NIP-66 relay discovery and
monitor announcements (kinds 30166/10166) are validated
on insert and stored with replaceable/addressable
semantics.

## Build

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j
    ./build/nostrc 7777 ./data

## Library API and options

Embedders (FFI or plain C) include `include/nostrc.h` and
open the relay with `nostrc_open_options()`:

    typedef struct {
      nostrc_threads threads;
      const char *identity_key_hex; /* 64 hex or NULL */
      const char *public_url;       /* or NULL */
      const char *admins_csv;       /* hex pubkeys comma-separated or NULL */
      int min_pow;                  /* 0 = none */
      const char *name;             /* NIP-11 or NULL */
      const char *description;
      const char *icon_url;
      const char *contact;
      int private_events;           /* 1 gate private kinds (default), 0 serve without AUTH */
    } nostrc_options;
    nostrc_relay *nostrc_open_options(const char *data_dir, int port,
                                      const nostrc_options *options);

Strings are copied during the call. A NULL string leaves
that setting to its default: `identity_key_hex` falls back
to `NOSTRC_RELAY_KEY`, then `<data_dir>/relay.key`;
`public_url` (used by NIP-62 vanish and the NIP-98 token
URL check) to `NOSTRC_URL`; `admins_csv` (pubkeys allowed
to call the NIP-86 management RPC) to `NOSTRC_ADMINS`;
`name`/`description`/`icon_url` to the values set through
the management RPC, then the built-in defaults. `contact`
is reported in NIP-11 when set. An invalid
`identity_key_hex` or `admins_csv` entry fails the open
(NULL) instead of silently falling back; the identity key
is taken from the struct directly and never written to
the process environment. `min_pow` is the NIP-13 minimum
(0 = none) and, when options are passed, wins over
`NOSTRC_MIN_POW`. `private_events=1` is the default gate
described above; `0` serves and accepts private kinds
without AUTH (protected events, NIP-70, and private
groups, NIP-29, stay gated). Note a zero-initialized
struct has `private_events=0`; set it to 1 explicitly for
the default. Passing NULL options, and the older
`nostrc_open()` / `nostrc_open_config()` entry points,
keep the previous behavior exactly. One relay per process
is assumed.

## Prebuilt releases

GitHub Releases carry stripped prebuilt libraries:
`libnostrc-linux-x64.so`, `libnostrc-linux-arm64.so`,
`nostrc-windows-x64.dll` and `libnostrc-android-arm64.so`
(Android with the C++ runtime embedded statically, so no
`libc++_shared.so` dependency; Windows with system DLLs
only), each with its SHA-256 in the release notes. They
are built and tested by `.github/workflows/release.yml`
on a `v*` tag or manual dispatch. macOS is not in the
release yet: the kqueue backend (`src/net_macos.c`) is
still a specification, not an implementation.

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
purpose: appends to one log are sequential by nature, so
extra writers only parallelize fanout/OK work.

## Layout

- `src/net.h` platform network interface
- `src/net_linux.c` epoll backend (implemented)
- `src/net_windows.c` WSAPoll backend (implemented)
- `src/compat.h` POSIX/Winsock portability layer
- `src/net_macos.c` kqueue backend (specification only)
- `src/config.c` thread-count configuration
- `src/options.c` nostrc_open_options() relay options
- `src/pipeline.h` verify/write/query pipeline contract
- `src/ws.c` WebSocket handshake and frames
- `src/event.c` event parsing, id and signature checks
- `src/store.c` append-only log store, indexes, counters
- `src/filter.c` NIP-01 filters
- `src/query.c` REQ execution
- `src/count.c` NIP-45 COUNT
- `src/neg.c` NIP-77 negentropy
- `src/pow.c` NIP-13 proof-of-work gate
- `src/delegation.c` NIP-26 delegation tag checks
- `src/search.c` NIP-50 search scoring
- `src/server.c` net loops, connection lifecycle
- `src/relay.c` dispatch, sequencer, pool workers, fanout

Linux/Android (epoll) and Windows (WSAPoll, MinGW) are
implemented and built in CI with unit and WebSocket
integration tests. The macOS kqueue backend is a
specification file with the same contract; it fails the
build loudly until implemented and tested there.

## Storage notes

Each event is stored once, as a record in an append-only
log mapped into memory:

    [u32 payload len][u8 state][u8 type][u16 reserved]
    [raw event JSON]

Metadata, counters and index vectors (all, tag, kind,
author, author+kind) live in RAM, maintained on insert
and rebuilt by scanning the log at open. Each meta holds
the record offset+length, so fetching raw JSON for a REQ
is a direct pointer into the mapping: no key lookup, no
raw cache. Deletion flips the record's one state byte
and moves nothing; indexes skip deleted metas.
Tombstones (NIP-09) and vanish requests (NIP-62) are
small records in the same log. When deleted records are
most of the log, opening rewrites it without them
(compaction). REQ replies go out with batched `writev`
over pointers into the mapping, with no user-space
copies.

## Benchmark

Local VM (shared, 1.5 CPU), 100k-event dataset, 8 load
connections, default threads (net=2, verify=4, write=1,
query=2, fanout=2): ingest ~11-12k events/s, latest_100
~12-17k queries/s, fanout 1,000 subscribers at 2,000
events/s with zero missed deliveries and p50 delivery
~0.1-0.2 s, ~171 MB on disk and ~156 MB RSS after
ingest, restart scan of 130k events ~1.4 s.
`libnostrc.so` is about 1.7 MB; most of it is
libsecp256k1 precomputed tables.

## CI

GitHub Actions builds and tests Linux and Windows, and
cross-builds Android (arm64-v8a, armeabi-v7a, x86_64)
with the NDK. The library is pure C: no C++ runtime
dependency on any platform.

## License

MIT. Bundled at build time: yyjson (MIT), libsecp256k1
(MIT).
