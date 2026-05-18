#include "parser.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect_int(const char *name, unsigned long long got,
                       unsigned long long want)
{
    if (got != want) {
        fprintf(stderr, "FAIL %s: got %llu want %llu\n", name, got, want);
        failures++;
    }
}

static void build_udp_packet(uint8_t *packet, size_t *len)
{
    memset(packet, 0, 64);
    *len = 64;

    packet[12] = 0x08;
    packet[13] = 0x00;

    uint8_t *ip = packet + 14;
    ip[0] = 0x45;
    ip[2] = 0x00;
    ip[3] = 28;
    ip[8] = 64;
    ip[9] = IP_PROTO_UDP;
    ip[12] = 10;
    ip[13] = 0;
    ip[14] = 0;
    ip[15] = 1;
    ip[16] = 192;
    ip[17] = 168;
    ip[18] = 1;
    ip[19] = 10;

    uint8_t *udp = ip + 20;
    udp[0] = 0x04;
    udp[1] = 0x00;
    udp[2] = 0x08;
    udp[3] = 0x00;
}

static void test_valid_udp(void)
{
    uint8_t packet[64];
    size_t len;
    struct parsed_packet parsed;

    build_udp_packet(packet, &len);
    enum parse_result result = parse_ethernet_ipv4(packet, len, &parsed);

    expect_int("valid_udp result", result, PARSE_OK);
    expect_int("valid_udp src_ip", parsed.key.src_ip, 0x0a000001u);
    expect_int("valid_udp dst_ip", parsed.key.dst_ip, 0xc0a8010au);
    expect_int("valid_udp src_port", parsed.key.src_port, 1024u);
    expect_int("valid_udp dst_port", parsed.key.dst_port, 2048u);
    expect_int("valid_udp proto", parsed.key.proto, IP_PROTO_UDP);
    expect_int("valid_udp payload", parsed.ip_payload_bytes, 8u);
}

static void test_too_short(void)
{
    uint8_t packet[8] = {0};
    struct parsed_packet parsed;
    enum parse_result result = parse_ethernet_ipv4(packet, sizeof(packet), &parsed);

    expect_int("too_short result", result, PARSE_TOO_SHORT);
}

static void test_unsupported_ethertype(void)
{
    uint8_t packet[64];
    size_t len;
    struct parsed_packet parsed;

    build_udp_packet(packet, &len);
    packet[12] = 0x86;
    packet[13] = 0xdd;

    enum parse_result result = parse_ethernet_ipv4(packet, len, &parsed);
    expect_int("unsupported_ethertype result", result, PARSE_UNSUPPORTED);
}

static void test_malformed_ihl(void)
{
    uint8_t packet[64];
    size_t len;
    struct parsed_packet parsed;

    build_udp_packet(packet, &len);
    packet[14] = 0x44;

    enum parse_result result = parse_ethernet_ipv4(packet, len, &parsed);
    expect_int("malformed_ihl result", result, PARSE_MALFORMED);
}

int main(void)
{
    test_valid_udp();
    test_too_short();
    test_unsupported_ethertype();
    test_malformed_ihl();

    if (failures != 0) {
        fprintf(stderr, "%d parser tests failed\n", failures);
        return 1;
    }

    puts("parser tests passed");
    return 0;
}
