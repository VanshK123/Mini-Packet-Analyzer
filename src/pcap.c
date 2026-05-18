#include "pcap.h"

#include <string.h>

#define PCAP_MAGIC_USEC 0xa1b2c3d4u
#define PCAP_MAGIC_USEC_SWAPPED 0xd4c3b2a1u
#define PCAP_LINKTYPE_ETHERNET 1u

static uint16_t bswap16(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t bswap32(uint32_t v)
{
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) |
           ((v & 0xff000000u) >> 24);
}

static uint16_t maybe_swap16(uint16_t v, int swapped)
{
    return swapped ? bswap16(v) : v;
}

static uint32_t maybe_swap32(uint32_t v, int swapped)
{
    return swapped ? bswap32(v) : v;
}

struct pcap_file_header {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct pcap_packet_header {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

int pcap_open(struct pcap_reader *reader, const char *path)
{
    if (reader == NULL || path == NULL) {
        return -1;
    }

    memset(reader, 0, sizeof(*reader));
    reader->fp = fopen(path, "rb");
    if (reader->fp == NULL) {
        return -1;
    }

    struct pcap_file_header header;
    if (fread(&header, sizeof(header), 1, reader->fp) != 1) {
        pcap_close(reader);
        return -1;
    }

    if (header.magic == PCAP_MAGIC_USEC) {
        reader->swapped = 0;
    } else if (header.magic == PCAP_MAGIC_USEC_SWAPPED) {
        reader->swapped = 1;
    } else {
        pcap_close(reader);
        return -1;
    }

    reader->link_type = maybe_swap32(header.network, reader->swapped);
    if (reader->link_type != PCAP_LINKTYPE_ETHERNET) {
        pcap_close(reader);
        return -1;
    }

    (void)maybe_swap16(header.version_major, reader->swapped);
    (void)maybe_swap16(header.version_minor, reader->swapped);
    return 0;
}

int pcap_next(struct pcap_reader *reader, uint8_t *buf, size_t buflen,
              size_t *packet_len, uint32_t *original_len)
{
    if (reader == NULL || reader->fp == NULL || buf == NULL ||
        packet_len == NULL || original_len == NULL) {
        return -1;
    }

    struct pcap_packet_header header;
    size_t n = fread(&header, 1, sizeof(header), reader->fp);
    if (n == 0) {
        return 0;
    }
    if (n != sizeof(header)) {
        return -1;
    }

    uint32_t incl_len = maybe_swap32(header.incl_len, reader->swapped);
    uint32_t orig_len = maybe_swap32(header.orig_len, reader->swapped);
    if (incl_len > buflen) {
        if (fseek(reader->fp, (long)incl_len, SEEK_CUR) != 0) {
            return -1;
        }
        *packet_len = 0;
        *original_len = orig_len;
        return 1;
    }

    if (fread(buf, 1, incl_len, reader->fp) != incl_len) {
        return -1;
    }

    *packet_len = incl_len;
    *original_len = orig_len;
    return 1;
}

void pcap_close(struct pcap_reader *reader)
{
    if (reader == NULL) {
        return;
    }

    if (reader->fp != NULL) {
        fclose(reader->fp);
    }

    reader->fp = NULL;
    reader->swapped = 0;
    reader->link_type = 0;
}
