# System design

## Architecture

```mermaid
flowchart LR
  CLI --> Coordinator
  Coordinator --> Header[Format header]
  Coordinator --> Producer[Chunk reader]
  Producer --> Queue[Bounded task queue]
  Queue --> W1[Worker 1]
  Queue --> WN[Worker N]
  W1 --> AES[AES-256-GCM]
  WN --> AES
  AES --> Writer[Offset-based writer]
  Writer --> Output
  Coordinator --> Progress
  AES --> Logger
```

## Producer-consumer and thread-pool workflow

```mermaid
sequenceDiagram
  participant P as Producer/main thread
  participant Q as Bounded TaskQueue
  participant W as Worker threads
  participant F as Output file
  P->>Q: enqueue chunk (blocks when full)
  W->>Q: wait/pop task
  W->>W: AES-GCM transform
  W->>F: write tag/data at chunk offset
  W->>P: future completion/progress
  P->>P: join all futures and verify hash
```

The condition variables sleep producers and consumers rather than spin. Pool shutdown stops new submissions, drains queued work, and joins each worker. A capacity of `2 × workers` provides backpressure.

## Chunk lifecycle and encryption pipeline

```mermaid
stateDiagram-v2
  [*] --> Read
  Read --> Queued
  Queued --> Running
  Running --> AuthenticatedCiphertext: encrypt
  Running --> AuthenticatedPlaintext: decrypt and verify tag
  AuthenticatedCiphertext --> OffsetWrite
  AuthenticatedPlaintext --> OffsetWrite
  OffsetWrite --> Logged
  Logged --> [*]
  Running --> Failed
  Failed --> Cleanup
```

Before encryption, the coordinator hashes the source and creates the header. Each worker authenticates the little-endian chunk ID as GCM additional data, preventing chunk substitution/reordering. Decryption first checks the header and exact container size, authenticates every chunk, reconstructs by deterministic plaintext offset, and finally checks SHA-256.

## Format invariants

- Fixed 128-byte little-endian v2 header: magic, version, chunk size, original size, chunk count, PBKDF2 iterations, salt, base nonce, SHA-256, a 16-byte GCM authentication tag, and reserved bytes.
- Record `i` begins at `128 + i × (chunk_size + 16)`.
- The final ciphertext can be shorter; every record has a 16-byte GCM tag.
- Expected container size is `128 + original_size + 16 × chunk_count`.
- The first 96 canonical header bytes are directly authenticated with a domain-separated GCM nonce. This also verifies the password for empty files, which have no chunk records.

## Performance method

Use a release build, a file larger than available filesystem cache effects, and repeat each worker count at least three times. Pinning CPU affinity and reporting median/p95 improve rigor. `benchmark` prints CSV; one thread is the sequential baseline. Speedup is `T1/Tn`, efficiency is `speedup/n`. End-to-end time includes hashing, allocation, reads, writes, and crypto, so storage may cap scaling.

## Failure behavior

- GCM authentication identifies a wrong password or modified chunk without releasing a successful output.
- Size/header validation rejects truncation and malformed inputs.
- Exceptions propagate through futures; the coordinator waits safely, logs the error, and removes partial output.
- Ctrl+C sets a signal-safe atomic cancellation flag. Already-running work finishes before cleanup.
- Write failures (including likely disk-full conditions) are reported and partial output is removed.

## Future extensions

Durable pause/resume requires an authenticated sidecar checkpoint containing input identity, format parameters, a completion bitmap, and atomic checkpoint updates. On resume, completed records must be verified before reuse. Compression should be independently framed per chunk before encryption; that requires a variable-length authenticated record table and limits cross-chunk compression ratio. Neither feature belongs in the current fixed-offset v1 format without a version change.
