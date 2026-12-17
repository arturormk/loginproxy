# LoginProxy performance

Measurements for Milestone 8 (BLUEPRINT §37), the changes they led to,
and what they mean for capacity. Reproduce them with `make bench`.

## Set-up

- Intel Core i7-10710U (6 cores, 12 threads, laptop part, turbo on),
  62 GB RAM, NVMe SSD with btrfs, Linux 6.8, Go 1.27.5.
- Client, LoginProxy and the application in one process over loopback
  TCP, so each request crosses two HTTP connections, as in production
  (NGINX → LoginProxy → application). NGINX itself is not included.
- `direct` is the client talking straight to the application: the
  baseline. `anonymous` goes through LoginProxy without credentials,
  `session` with a session cookie, `token` with an access token.
- Real realm and sessions databases with `synchronous=FULL`. Password
  hashing uses the default parameters (Argon2id, 64 MiB, 3 passes).

Laptops throttle; treat numbers as ±10%.

## Results

### Requests (`internal/proxy`)

Small `GET` answered with `ok`:

| Benchmark | direct | anonymous | session | token |
|---|---|---|---|---|
| one at a time, per request | 52 µs | 128 µs | 218 µs | 214 µs |
| parallel, per request | 7.7 µs | 18 µs | 32 µs | 32 µs |
| parallel, requests per second | 130,000 | 55,000 | 31,000 | 32,000 |
| allocations per request | 59 | 161 | 300 | 300 |

What LoginProxy adds is the difference with `direct`: about 75 µs for
an anonymous request one at a time, and 90 µs more to validate a session
or token. In parallel, the extra cost of authentication is about 14 µs of
CPU time per request. Validation costs the same with a cookie or a token.

### Streaming (`internal/proxy`)

64 MiB bodies; the memory columns are per transfer:

| Benchmark | direct | anonymous | session |
|---|---|---|---|
| download | 5.5 GB/s | 2.4 GB/s | 2.2 GB/s |
| upload | 3.6 GB/s | 2.4 GB/s | 2.4 GB/s |
| memory, download | 6 KB | 17 KB | 22 KB |
| memory, upload | 40 KB | 89 KB | 99 KB |
| range request (1,000 bytes) | 57 µs | 134 µs | 225 µs |

Memory per transfer does not grow with the body: bodies stream and are
never buffered (also tested by `TestUploadIsForwardedProgressively` and
`TestDownloadIsForwardedProgressively`). Throughput through two loopback
hops is far above any network link LoginProxy will sit behind.

### Sessions (`internal/session`)

| Benchmark | Result |
|---|---|
| `Validate`, parallel, no last-use update due | 5.6 µs |
| `Validate`, parallel, last-use update every time | 5.6 µs |
| `FlushTouches`, 10,000 pending updates in one transaction | 50 ms |

### Passwords (`internal/realm`)

| Benchmark | Result |
|---|---|
| `Authenticate`, correct password, parallel | 24.6 ms |
| `Authenticate`, unknown user, parallel | 24.3 ms |

A sign-in costs one Argon2id hash: 64 MiB and about 25 ms of a core.
Unknown users cost the same, by design, so timing does not reveal which
names exist. With `password_hashing.max_concurrent` at its default
(the number of CPUs), this machine handles roughly 40 sign-ins a second
and at most 12 × 64 MiB = 768 MiB of hashing memory at once.

## Changes made from these measurements

### Last-use times were written in the request path (ADR 0018)

The first measurement of `Validate` with a last-use update every time
gave **40.7 ms** per validation: each update was a transaction committed
with a disk flush (about 11 ms on this disk), and concurrent writers
queued behind each other. Limited to once a minute per credential, that
capped LoginProxy at about 1,500 credentials active within any minute.
Updates are now collected in memory and written every 10 seconds in one
transaction: 13.5 µs per validation (5.6 µs after the next change), and
10,000 updates take 50 ms to write.

### Most queries opened a new SQLite connection

`database/sql` keeps two idle connections by default. Under parallel
load, most queries found no idle connection, opened a new one and closed
it afterwards, and opening a SQLite connection parses the schema. The
profile of parallel session requests showed 46% of CPU time in
`sqlite.newConn`. The pool now keeps up to 16 connections open
(`sqlitedb.MaxConns`):

| Benchmark | before | after |
|---|---|---|
| `Validate`, parallel | 12.9 µs | 5.6 µs |
| session request, parallel | 116 µs | 32 µs |

### Proxy copy buffers were allocated per request

`httputil.ReverseProxy` allocates a 32 KiB buffer per response unless it
is given a pool. With a `sync.Pool`, an anonymous request went from 47 KB
to 14 KB allocated, and from 139 µs to 128 µs.

## Capacity

For one LoginProxy on hardware like this:

- **Authenticated requests**: about 30,000 a second of LoginProxy's own
  CPU across all cores. Applications and NGINX will run out first.
- **Concurrent sessions**: no limit from writing last-use times. Each
  active credential costs at most one row update a minute, written in
  batches.
- **Sign-ins**: about 40 a second, bounded by Argon2id. Raising
  `max_concurrent` above the CPU count adds memory, not throughput.
- **Memory**: a few tens of MiB at rest, plus 64 MiB per concurrent
  sign-in, plus about 100 KB per transfer in progress.
- **Writes**: sign-ins, sign-outs and administrative changes commit
  synchronously, one at a time (SQLite allows one writer). At about 11 ms
  per commit on this disk, that is about 90 such changes a second per
  database, far above the sign-in rate the hash allows.
