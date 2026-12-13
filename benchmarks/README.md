# Core performance benchmark

`npm run bench` runs actual Node v22 Web Crypto and embedded Go WASM; no browser DOM. 1, 10 and 32 MiB CSPRNG data, compression disabled, default PBKDF2 600k, one layer (AES-GCM) or two (AES-GCM then XChaCha20-Poly1305), 3 iterations, warm runtime. Each run creates a complete HTML container including encrypted clean app and restores original data, which is hash-checked. Times are median wall-clock for complete creation and core recovery, not KDF-only. RSS delta is only a before/after process measurement (includes allocator/GC effects), **not peak memory** or per-file memory requirement. Benchmarks do not include browser parsing, file dialog, user entry, disk writes, mobile or real network. Hardware: AMD EPYC 9V74, shared Linux container. See `results.json`, `results.csv`, `run.log` for measured samples.

## 0.2.0 results

| Input | Layers | Output HTML (MiB) | Create (s) | Recover (s) |
|---:|---:|---:|---:|---:|
| 1 MiB | 1 | 2.37 | 0.242 | 0.170 |
| 1 MiB | 2 | 3.28 | 0.419 | 0.352 |
| 10 MiB | 1 | 14.37 | 0.546 | 0.277 |
| 10 MiB | 2 | 15.28 | 0.916 | 0.525 |
| 32 MiB | 1 | 43.70 | 1.726 | 0.539 |
| 32 MiB | 2 | 44.61 | 2.542 | 1.090 |

`npm run bench:trust` measures safe recovery, Ed25519 sign/verify and lifetime maximum process RSS on a fresh process for each workload. One sample each, including setup and all operations in the process (not isolated browser memory). At 32 MiB, max RSS was 529–548 MiB; keep current limits until true streaming and browser memory testing. Raw `trust-results.json`, `trust-run.log`. Core logs: `run-0.2.log`; previous 0.1.0 CSV/JSON and run.log retained.
