# Core performance benchmark

`npm run bench` exercises Node 22 Web Crypto and the embedded dependencies on 1, 10 and 32 MiB CSPRNG data, compression disabled. One layer uses AES-GCM; two layers add XChaCha20-Poly1305. Each run creates a complete HTML container and checks restored data. `npm run bench:trust` measures safe recovery, Ed25519 sign/verify and per-workload process lifetime max RSS. Neither Node benchmark measures browser or mobile peak memory. Generated raw JSON/CSV are ignored; versioned stdout logs preserve observations.

## 0.2.1 results

Argon2id 64 MiB, 3 passes and 4 lanes for each layer, Node 22.16.0. Core timings are medians of 3 samples. In the independent trust benchmark the 32 MiB workloads reached 444–447 MiB process lifetime maximum RSS. Keep the 32 MiB cap; this is not browser peak or an isolated recovery allocation. See [core output](./run-0.2.1.log) and [trust output](./trust-run-0.2.1.log).

Desktop UI latency on Intel i9-9900K (Playwright, offline local file, 1 KiB synthetic AES single layer). Median create/unlock wall time in seconds, three runs per setting; this is not isolated KDF time or a mobile test.

| Engine | Argon2id 64 MiB/3/4 | Argon2id 128 MiB/3/4 |
|---|---:|---:|
| Chromium | 0.291 / 0.321 | 0.525 / 0.560 |
| Firefox | 0.400 / 0.306 | 0.636 / 0.526 |
| WebKit | 0.340 / 0.298 | 0.563 / 0.503 |

## Historical 0.2.0 results

PBKDF2-SHA256 at 600,000 iterations and the old Go XChaCha runtime.

| Input | Layers | Output HTML (MiB) | Create (s) | Recover (s) |
|---:|---:|---:|---:|---:|
| 1 MiB | 1 | 2.37 | 0.242 | 0.170 |
| 1 MiB | 2 | 3.28 | 0.419 | 0.352 |
| 10 MiB | 1 | 14.37 | 0.546 | 0.277 |
| 10 MiB | 2 | 15.28 | 0.916 | 0.525 |
| 32 MiB | 1 | 43.70 | 1.726 | 0.539 |
| 32 MiB | 2 | 44.61 | 2.542 | 1.090 |

`npm run bench:trust` measures safe recovery, Ed25519 sign/verify and lifetime maximum process RSS on a fresh process for each workload. One sample each, including setup and all operations in the process (not isolated browser memory). At 32 MiB, max RSS was 529–548 MiB; keep current limits until true streaming and browser memory testing. Raw `trust-results.json`, `trust-run.log`. Core logs: `run-0.2.log`; previous 0.1.0 CSV/JSON and run.log retained.
