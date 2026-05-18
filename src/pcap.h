#ifndef PACKET_ANALYZER_PCAP_H
#define PACKET_ANALYZER_PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct pcap_reader {
    FILE *fp;
    int swapped;
    uint32_t link_type;
};

int pcap_open(struct pcap_reader *reader, const char *path);
int pcap_next(struct pcap_reader *reader, uint8_t *buf, size_t buflen,
              size_t *packet_len, uint32_t *original_len);
void pcap_close(struct pcap_reader *reader);

#endif
