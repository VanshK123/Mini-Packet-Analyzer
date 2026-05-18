#ifndef PACKET_ANALYZER_STATS_H
#define PACKET_ANALYZER_STATS_H

#include <stdint.h>

struct analyzer_stats {
    uint64_t processed_packets;
    uint64_t parsed_packets;
    uint64_t unsupported_packets;
    uint64_t malformed_packets;
    uint64_t too_short_packets;
    uint64_t total_bytes;
};

double monotonic_seconds(void);
void print_stats(const struct analyzer_stats *stats, uint64_t unique_flows,
                 uint64_t collisions, uint64_t drops, double elapsed_sec);

#endif
