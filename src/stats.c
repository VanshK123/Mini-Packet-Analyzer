#include "stats.h"

#include <stdio.h>
#include <time.h>

double monotonic_seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

void print_stats(const struct analyzer_stats *stats, uint64_t unique_flows,
                 uint64_t collisions, uint64_t drops, double elapsed_sec)
{
    double pps = 0.0;
    double mibps = 0.0;

    if (elapsed_sec > 0.0) {
        pps = (double)stats->processed_packets / elapsed_sec;
        mibps = ((double)stats->total_bytes / (1024.0 * 1024.0)) / elapsed_sec;
    }

    printf("Processed packets: %llu\n",
           (unsigned long long)stats->processed_packets);
    printf("Parsed IPv4 TCP/UDP: %llu\n",
           (unsigned long long)stats->parsed_packets);
    printf("Unsupported packets: %llu\n",
           (unsigned long long)stats->unsupported_packets);
    printf("Malformed packets: %llu\n",
           (unsigned long long)stats->malformed_packets);
    printf("Too-short packets: %llu\n",
           (unsigned long long)stats->too_short_packets);
    printf("Unique flows: %llu\n", (unsigned long long)unique_flows);
    printf("Flow-table collisions: %llu\n", (unsigned long long)collisions);
    printf("Flow-table drops: %llu\n", (unsigned long long)drops);
    printf("Elapsed: %.6f sec\n", elapsed_sec);
    printf("Throughput: %.2f pkt/s, %.2f MiB/s\n", pps, mibps);
}
