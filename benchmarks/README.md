# Benchmarks

Run a release build against representative data:

```bash
encryptor benchmark path/to/large.bin benchmarks/run --threads 1,2,4,8,16 > benchmarks/results.csv
```

Record the CPU, storage device, OpenSSL version, operating system, chunk size, and at least three runs per configuration. Do not claim a speedup until it has been measured on the target machine.
