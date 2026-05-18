#ifndef PACKET_ANALYZER_PARSER_H
#define PACKET_ANALYZER_PARSER_H

#include <stddef.h>
#include <stdint.h>

#define ETH_TYPE_IPV4 0x0800u
#define IP_PROTO_TCP 6u
#define IP_PROTO_UDP 17u

struct flow_key {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t proto;
};

struct parsed_packet {
    struct flow_key key;
    uint32_t ip_payload_bytes;
};

enum parse_result {
    PARSE_OK = 0,
    PARSE_TOO_SHORT,
    PARSE_UNSUPPORTED,
    PARSE_MALFORMED
};

enum parse_result parse_ethernet_ipv4(const uint8_t *packet, size_t len,
                                      struct parsed_packet *out);

const char *parse_result_name(enum parse_result result);
const char *protocol_name(uint8_t proto);
void format_ipv4(uint32_t ip, char *buf, size_t buflen);

#endif
