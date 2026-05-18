#include "parser.h"

#include <stdio.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

enum parse_result parse_ethernet_ipv4(const uint8_t *packet, size_t len,
                                      struct parsed_packet *out)
{
    const size_t eth_len = 14;

    if (packet == NULL || out == NULL) {
        return PARSE_MALFORMED;
    }

    memset(out, 0, sizeof(*out));

    if (len < eth_len) {
        return PARSE_TOO_SHORT;
    }

    uint16_t eth_type = read_be16(packet + 12);
    if (eth_type != ETH_TYPE_IPV4) {
        return PARSE_UNSUPPORTED;
    }

    const uint8_t *ip = packet + eth_len;
    size_t ip_avail = len - eth_len;
    if (ip_avail < 20) {
        return PARSE_TOO_SHORT;
    }

    uint8_t version = (uint8_t)(ip[0] >> 4);
    uint8_t ihl_words = (uint8_t)(ip[0] & 0x0f);
    size_t ihl = (size_t)ihl_words * 4u;

    if (version != 4 || ihl < 20 || ip_avail < ihl) {
        return PARSE_MALFORMED;
    }

    uint16_t total_len = read_be16(ip + 2);
    if (total_len < ihl || ip_avail < total_len) {
        return PARSE_MALFORMED;
    }

    uint8_t proto = ip[9];
    if (proto != IP_PROTO_TCP && proto != IP_PROTO_UDP) {
        return PARSE_UNSUPPORTED;
    }

    const uint8_t *l4 = ip + ihl;
    size_t l4_len = (size_t)total_len - ihl;
    if (l4_len < 4) {
        return PARSE_TOO_SHORT;
    }

    out->key.src_ip = read_be32(ip + 12);
    out->key.dst_ip = read_be32(ip + 16);
    out->key.src_port = read_be16(l4);
    out->key.dst_port = read_be16(l4 + 2);
    out->key.proto = proto;
    out->ip_payload_bytes = l4_len;

    return PARSE_OK;
}

const char *parse_result_name(enum parse_result result)
{
    switch (result) {
    case PARSE_OK:
        return "ok";
    case PARSE_TOO_SHORT:
        return "too_short";
    case PARSE_UNSUPPORTED:
        return "unsupported";
    case PARSE_MALFORMED:
        return "malformed";
    default:
        return "unknown";
    }
}

const char *protocol_name(uint8_t proto)
{
    switch (proto) {
    case IP_PROTO_TCP:
        return "TCP";
    case IP_PROTO_UDP:
        return "UDP";
    default:
        return "OTHER";
    }
}

void format_ipv4(uint32_t ip, char *buf, size_t buflen)
{
    snprintf(buf, buflen, "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xffu),
             (unsigned)((ip >> 16) & 0xffu),
             (unsigned)((ip >> 8) & 0xffu),
             (unsigned)(ip & 0xffu));
}
