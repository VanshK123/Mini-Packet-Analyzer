#ifndef PACKET_ANALYZER_FLOW_TABLE_H
#define PACKET_ANALYZER_FLOW_TABLE_H

#include "parser.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct flow_entry {
    struct flow_key key;
    uint64_t packets;
    uint64_t bytes;
    bool used;
};

struct flow_table {
    struct flow_entry *entries;
    size_t capacity;
    size_t count;
    uint64_t collisions;
    uint64_t drops;
};

bool flow_table_init(struct flow_table *table, size_t capacity);
void flow_table_free(struct flow_table *table);
bool flow_table_add(struct flow_table *table, const struct flow_key *key,
                    uint32_t bytes);
void flow_table_print_top(const struct flow_table *table, size_t top_n);

#endif
