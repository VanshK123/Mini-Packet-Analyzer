# Mini Packet Analyzer

A small C-based packet analyzer built to practice Linux networking, packet parsing,
flow accounting, and performance measurement.

It parses Ethernet, IPv4, TCP, and UDP packets from either an offline pcap file or a
synthetic packet generator, tracks per-flow packet/byte counts, and reports basic
throughput metrics.

## Why This Project Exists

This project maps directly to networking software work:

- C on Linux: pointers, structs, byte order, build tooling.
- Networking: Ethernet, IPv4, TCP, UDP, 5-tuple flows.
- Performance: simple hot path, flow-table design, throughput metrics.
- Architecture: cache-aware fixed-size hash table and compact per-flow state.
- Automation: Python benchmark runner.
- Open-source workflow: readable README, tests, docs, and Makefile.

## Build

```sh
make
```

## Run Tests

```sh
make test
```

## Run Synthetic Benchmark

```sh
make run-synthetic
```

or:

```sh
./packet-analyzer --synthetic 1000000
```

## Analyze a pcap File

```sh
./packet-analyzer --pcap traffic.pcap
```

This supports classic pcap files with Ethernet link type. It does not support pcapng.

## Benchmark Helper

```sh
python3 scripts/run_benchmark.py --packets 100000 500000 1000000
```

## Example Output

```text
Processed packets: 1000000
Parsed IPv4 TCP/UDP: 1000000
Unique flows: 4096
Elapsed: 0.043 sec
Throughput: 23255813 pkt/s, 1782.38 MiB/s

Top flows:
  10.0.0.1:1024 -> 192.168.1.1:2048 UDP  packets=245 bytes=197960
```

## Possible Extensions

- Add live capture with `AF_PACKET`.
- Add IPv6 parsing.
- Add VLAN tag parsing.
- Add multi-threaded sharded flow tables.
- Add DPDK mode.
- Add `perf` flamegraph notes.
