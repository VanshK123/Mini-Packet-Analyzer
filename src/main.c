#include "flow_table.h"
#include "parser.h"
#include "pcap.h"
#include "stats.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_FLOW_CAPACITY 65536u
#define DEFAULT_TOP_N 10u
#define MAX_PACKET_SIZE 65535u

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --pcap FILE [--flows N] [--top N]\n"
            "  %s --synthetic PACKETS [--flows N] [--top N]\n",
            prog, prog);
}

static int parse_u64(const char *s, uint64_t *out)
{
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static void account_parse_result(struct analyzer_stats *stats,
                                 enum parse_result result)
{
    switch (result) {
    case PARSE_OK:
        stats->parsed_packets++;
        break;
    case PARSE_TOO_SHORT:
        stats->too_short_packets++;
        break;
    case PARSE_UNSUPPORTED:
        stats->unsupported_packets++;
        break;
    case PARSE_MALFORMED:
    default:
        stats->malformed_packets++;
        break;
    }
}

static void build_synthetic_packet(uint8_t *packet, size_t *len, uint64_t i)
{
    uint64_t flow_id = i % 4096u;

    memset(packet, 0, 64);
    *len = 64;

    packet[12] = 0x08;
    packet[13] = 0x00;

    uint8_t *ip = packet + 14;
    ip[0] = 0x45;
    ip[2] = 0x00;
    ip[3] = 50;
    ip[8] = 64;
    ip[9] = (flow_id & 1u) ? IP_PROTO_TCP : IP_PROTO_UDP;

    uint32_t src = 0x0a000001u + (uint32_t)flow_id;
    uint32_t dst = 0xc0a80101u + (uint32_t)((flow_id / 16u) % 256u);
    ip[12] = (uint8_t)(src >> 24);
    ip[13] = (uint8_t)(src >> 16);
    ip[14] = (uint8_t)(src >> 8);
    ip[15] = (uint8_t)src;
    ip[16] = (uint8_t)(dst >> 24);
    ip[17] = (uint8_t)(dst >> 16);
    ip[18] = (uint8_t)(dst >> 8);
    ip[19] = (uint8_t)dst;

    uint8_t *l4 = ip + 20;
    uint16_t src_port = (uint16_t)(1024u + flow_id);
    uint16_t dst_port = (uint16_t)(2048u + ((flow_id * 7u) % 16384u));
    l4[0] = (uint8_t)(src_port >> 8);
    l4[1] = (uint8_t)src_port;
    l4[2] = (uint8_t)(dst_port >> 8);
    l4[3] = (uint8_t)dst_port;
}

static int handle_packet(struct flow_table *flows, struct analyzer_stats *stats,
                         const uint8_t *packet, size_t len)
{
    struct parsed_packet parsed;
    enum parse_result result = parse_ethernet_ipv4(packet, len, &parsed);

    stats->processed_packets++;
    stats->total_bytes += len;
    account_parse_result(stats, result);

    if (result == PARSE_OK) {
        (void)flow_table_add(flows, &parsed.key, parsed.ip_payload_bytes);
    }

    return 0;
}

static int run_synthetic(uint64_t packets, struct flow_table *flows,
                         struct analyzer_stats *stats)
{
    uint8_t packet[128];

    for (uint64_t i = 0; i < packets; i++) {
        size_t len = 0;
        build_synthetic_packet(packet, &len, i);
        if (handle_packet(flows, stats, packet, len) != 0) {
            return -1;
        }
    }

    return 0;
}

static int run_pcap(const char *path, struct flow_table *flows,
                    struct analyzer_stats *stats)
{
    struct pcap_reader reader;
    uint8_t packet[MAX_PACKET_SIZE];

    if (pcap_open(&reader, path) != 0) {
        fprintf(stderr, "failed to open pcap file: %s\n", path);
        return -1;
    }

    for (;;) {
        size_t len = 0;
        uint32_t original_len = 0;
        int rc = pcap_next(&reader, packet, sizeof(packet), &len, &original_len);
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            fprintf(stderr, "error while reading pcap file\n");
            pcap_close(&reader);
            return -1;
        }
        if (len == 0) {
            stats->processed_packets++;
            stats->too_short_packets++;
            stats->total_bytes += original_len;
            continue;
        }
        if (handle_packet(flows, stats, packet, len) != 0) {
            pcap_close(&reader);
            return -1;
        }
    }

    pcap_close(&reader);
    return 0;
}

int main(int argc, char **argv)
{
    const char *pcap_path = NULL;
    uint64_t synthetic_packets = 0;
    uint64_t flow_capacity = DEFAULT_FLOW_CAPACITY;
    uint64_t top_n = DEFAULT_TOP_N;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--synthetic") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &synthetic_packets) != 0) {
                usage(argv[0]);
                return 2;
            }
        } else if (strcmp(argv[i], "--flows") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &flow_capacity) != 0 || flow_capacity == 0) {
                usage(argv[0]);
                return 2;
            }
        } else if (strcmp(argv[i], "--top") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &top_n) != 0) {
                usage(argv[0]);
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if ((pcap_path == NULL && synthetic_packets == 0) ||
        (pcap_path != NULL && synthetic_packets != 0)) {
        usage(argv[0]);
        return 2;
    }

    struct flow_table flows;
    struct analyzer_stats stats = {0};

    if (!flow_table_init(&flows, (size_t)flow_capacity)) {
        fprintf(stderr, "failed to allocate flow table\n");
        return 1;
    }

    double start = monotonic_seconds();
    int rc;
    if (pcap_path != NULL) {
        rc = run_pcap(pcap_path, &flows, &stats);
    } else {
        rc = run_synthetic(synthetic_packets, &flows, &stats);
    }
    double elapsed = monotonic_seconds() - start;

    if (rc != 0) {
        flow_table_free(&flows);
        return 1;
    }

    print_stats(&stats, flows.count, flows.collisions, flows.drops, elapsed);
    flow_table_print_top(&flows, (size_t)top_n);

    flow_table_free(&flows);
    return 0;
}
