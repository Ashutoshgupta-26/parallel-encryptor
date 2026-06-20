# ⚡ Parallel Encryptor (Version 3)

A high-performance concurrent file encryption, compression, and profiling system built in C++20. The suite features polymorphic cryptographic engines, multi-stream compression pipelines, concurrent task scheduling, SQLite-backed profiling, and a premium glassmorphic systems dashboard.

The core design centers on high-throughput multithreaded systems execution rather than custom cryptography, implementing safe chunk-based out-of-order processing with bounded-memory guarantees.

---

## 🏗️ System Architecture

The project decouples IO streaming, compression, encryption, and task orchestration into discrete components. Chunks are read, compressed, and encrypted concurrently using a lock-free worker pool.

```mermaid
graph TD
    A[Input Target Path] --> B{Folder, Batch, or Single?}
    B -->|Single File| C[Chunk Streamer]
    B -->|Folder/Batch| D[Concurrent Job Scheduler]
    D -->|Task Allocation| C
    C -->|4 MiB Chunk Stream| E[Lock-Free Task Queue]
    E -->|Worker Thread Pool| F[Task Processing Pipeline]
    F -->|Polymorphic Cryptography| G[Cipher Engine]
    F -->|Pre-Encryption Compression| H[Compression Engine]
    G -->|AES-256-GCM / AES-128-GCM / ChaCha20| I[Authenticated Write offset]
    H -->|LZ4 / Zlib Deflate| I
    I --> J[V3 Authenticated Binary Header]
    I --> K[Encrypted .pfe Output]
```

---

## ✨ Features & Technical Depth

### 1. Polymorphic Cryptography (AEAD)
* **Polymorphic Factory**: Implements `CipherEngine` interface with concrete OpenSSL EVP bindings for `AES-256-GCM`, `AES-128-GCM`, and `ChaCha20-Poly1305`.
* **Authenticated Chunks**: Each block is independently authenticated using its chunk ID as Associated Authenticated Data (AAD) to prevent block-reordering attacks.
* **Passphrase KDF**: Key derivation via PBKDF2-HMAC-SHA256 (600,000 iterations default) with cryptographically secure random salts.

### 2. Dual-Engine Compression Pipeline
* **High-Speed LZ4**: Geared for real-time memory-speed compression before encryption.
* **Maximum Ratio Zlib**: Standard deflate compression for optimized storage footprints.
* **Smart Extension Bypass**: Inspects headers and paths to automatically skip compression for uncompressible file types (e.g., `.zip`, `.mp4`, `.png`, `.mp3`) to avoid double-processing overhead.

### 3. Concurrent Job Orchestration
* **Recursive Folder Scanning**: Recreates folder catalogs, stores empty directory models, and executes directory-wide operations inside a password-encrypted `.folder_metadata` container.
* **Job Scheduler**: Manages queue tasks for multi-file batch operations using worker pool delegation without nested thread oversubscription.
* **Persistent File Handles**: Employs single-open write streams to completely avoid file-descriptor thrashing during out-of-order writes.

### 4. SQLite Performance Profiling
* **Repeated Sweeps**: Sweeps algorithms (`compare` subcommand) across multiple threads (e.g., 1T, 2T, 4T, 8T) to evaluate CPU scaling curves and Amdahl's Law efficiencies.
* **Persistent Runs database**: Automatically archives size, thread counts, algorithm throughput, memory allocation, and runtimes into a local SQLite database (`benchmarks.db`).

### 5. Premium Glassmorphic Web UI
* **Real-Time Systems Dashboard**: Streams progress, chunk completions, thread status metrics, and estimated time of arrival (ETA) via Node.js SSE (Server-Sent Events) channels.
* **Interactive Compare Table**: Renders active scalability grids comparing execution speeds, memory usage, and throughput with visual progress bars.
* **Archive Log Controller**: Review historical database benchmarks and clear database run logs directly from the UI header panel.

---

## 📁 Repository Structure

```text
├── src/                      # C++ source implementations
│   ├── AlgorithmFactory.cpp  # polymorphic EVP engine instantiator
│   ├── BenchmarkEngine.cpp   # algorithm and thread sweep engine
│   ├── CompressionEngine.cpp # LZ4 and Zlib compression pipelines
│   ├── EncryptionEngine.cpp  # chunk-based cryptographic wrappers
│   ├── FileManager.cpp       # Version 3 header I/O and stream bounds
│   ├── FolderScanner.cpp     # recursive catalog scanning & metadata
│   ├── JobScheduler.cpp      # batch processing & thread task queue
│   ├── SQLiteManager.cpp     # SQLite persistent benchmark archiving
│   └── main.cpp              # CLI parser, command dispatcher
├── include/                  # header declarations
├── gui/                      # Node.js GUI dashboard
│   ├── public/index.html     # glassmorphic dashboard frontend
│   └── server.js             # Express API streaming SSE server
├── tests/                    # test suites for algorithms, compression, & DB
├── CMakeLists.txt            # CMake build definitions
└── run-gui.bat               # Windows desktop quick launcher
```

---

## 🛠️ Build and Verify

### Prerequisites
* **C++ Compiler**: GCC (MinGW-w64 on Windows) or Clang supporting C++20.
* **CMake**: Version 3.20 or newer.
* **OpenSSL 3**: Dev libraries for cryptographic EVP functions.
* **Zlib & SQLite3**: Standard development dependencies.
* **Node.js**: Version 16+ for running the UI server.

### 1. Compile C++ Core & Run Tests
Open your terminal (configured with compiler paths, e.g. MSYS2/UCRT64 on Windows) and run:

```bash
# Configure release build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release

# Compile core binary
cmake --build build --config Release

# Execute test suite
ctest --test-dir build -C Release --output-on-failure
```

### 2. Start the Desktop GUI Dashboard
Simply run the quick launcher:

```bash
# On Windows
.\run-gui.bat

# On Linux/macOS
cd gui
npm install
node server.js
```
Then navigate to **`http://localhost:3000`** in your browser.

---

## 💻 CLI Commands

Run the compiled executable directly from the command line:

```bash
# 1. Encrypt/Decrypt single file with compression & custom threads
encryptor encrypt input.dat encrypted.dat.pfe --threads 8 --algorithm aes-256 --compression lz4
encryptor decrypt encrypted.dat.pfe decrypted.dat --threads 8

# 2. Encrypt/Decrypt directory recursively (creates and decrypts metadata)
encryptor folder encrypt Documents/ EncryptedDocs/ --threads 4
encryptor folder decrypt EncryptedDocs/ DecryptedDocs/ --threads 4

# 3. Batch encrypt files simultaneously
encryptor batch encrypt doc1.txt,doc2.pdf enc1.pfe,enc2.pfe --threads 4

# 4. Profile algorithm scalability sweeps and output CSV
encryptor compare sample_file.bin --threads 8 --db benchmarks.db

# 5. Extract database history logs
encryptor history --db benchmarks.db
```

---

## 📈 Scalability Benchmark Summary

When running the **Scalability Sweep** through the GUI, the system generates performance scaling benchmarks similar to this profile:

| Threads | Algorithm | Execution Time (s) | Speedup | Throughput (MiB/s) | Memory Allocation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1T** | AES-256-GCM | 1.200s | 1.0x (Baseline) | 83.3 MiB/s | 12 MB |
| **2T** | AES-256-GCM | 0.631s | 1.9x | 158.4 MiB/s | 24 MB |
| **4T** | AES-256-GCM | 0.333s | 3.6x | 300.3 MiB/s | 48 MB |
| **8T** | AES-256-GCM | 0.214s | 5.6x | 467.2 MiB/s | 96 MB |

---

## 🔒 Security Statement & File Format V3
* **128-byte Header**: Stores format version (3), cipher type byte, compression type byte, random salt (16 bytes), random base nonce (12 bytes), and GCM authentication tag.
* **Memory Bounds**: Because input is read as discrete 4 MiB chunks, memory allocation is bounded at `O(threads × chunk_size)`, ensuring safe execution on files exceeding system RAM.
* **Disclaimer**: This is a performance benchmarking and systems engineering demonstration tool. While it uses cryptographically secure algorithms and parameters, it has not been externally audited.
