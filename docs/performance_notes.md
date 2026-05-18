# Performance Notes

## Current Design

The analyzer uses a fixed-size open-addressed hash table for flows. This avoids
dynamic allocation in the packet hot path once the table is allocated.

The flow key is the IPv4 5-tuple:

- source IP
- destination IP
- source port
- destination port
- protocol

Only Ethernet + IPv4 + TCP/UDP packets are counted as parsed flows.

## Why This Is Reasonable for a Small Networking Project

- Fixed-size tables are common in fast paths because allocation is expensive.
- Compact structs improve cache locality.
- Linear probing is simple and often effective when load factor is controlled.
- The parser avoids copying packet data.

## Bottlenecks to Investigate

Use:

```sh
perf stat ./packet-analyzer --synthetic 10000000
perf record -g ./packet-analyzer --synthetic 10000000
perf report
```

Look for:

- time spent hashing
- branch misses in parsing
- cache misses in the flow table
- cost of formatted output

## Ideas for Optimization

- Batch packet parsing.
- Shard flow tables per worker thread.
- Align hot structs to cache lines.
- Use prefetching before flow-table lookup.
- Separate hot counters from rarely used metadata.
- Add a faster hash for the exact workload.
