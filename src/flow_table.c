#include "flow_table.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool flow_key_equal(const struct flow_key *a, const struct flow_key *b)
{
    return a->src_ip == b->src_ip &&
           a->dst_ip == b->dst_ip &&
           a->src_port == b->src_port &&
           a->dst_port == b->dst_port &&
           a->proto == b->proto;
}

static uint64_t flow_hash(const struct flow_key *key)
{
    uint64_t h = 1469598103934665603ull;
    uint64_t fields[] = {
        key->src_ip,
        key->dst_ip,
        key->src_port,
        key->dst_port,
        key->proto,
    };

    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        uint64_t value = fields[i];
        h ^= value;
        h *= 1099511628211ull;
        h ^= value >> 32;
        h *= 1099511628211ull;
    }

    return h;
}

bool flow_table_init(struct flow_table *table, size_t capacity)
{
    if (table == NULL || capacity == 0) {
        return false;
    }

    table->entries = calloc(capacity, sizeof(*table->entries));
    if (table->entries == NULL) {
        return false;
    }

    table->capacity = capacity;
    table->count = 0;
    table->collisions = 0;
    table->drops = 0;
    return true;
}

void flow_table_free(struct flow_table *table)
{
    if (table == NULL) {
        return;
    }

    free(table->entries);
    table->entries = NULL;
    table->capacity = 0;
    table->count = 0;
    table->collisions = 0;
    table->drops = 0;
}

bool flow_table_add(struct flow_table *table, const struct flow_key *key,
                    uint32_t bytes)
{
    if (table == NULL || table->entries == NULL || key == NULL) {
        return false;
    }

    if (table->count == table->capacity) {
        table->drops++;
        return false;
    }

    uint64_t hash = flow_hash(key);
    size_t start = (size_t)(hash % table->capacity);

    for (size_t probe = 0; probe < table->capacity; probe++) {
        size_t idx = (start + probe) % table->capacity;
        struct flow_entry *entry = &table->entries[idx];

        if (!entry->used) {
            entry->used = true;
            entry->key = *key;
            entry->packets = 1;
            entry->bytes = bytes;
            table->count++;
            table->collisions += probe;
            return true;
        }

        if (flow_key_equal(&entry->key, key)) {
            entry->packets++;
            entry->bytes += bytes;
            table->collisions += probe;
            return true;
        }
    }

    table->drops++;
    return false;
}

static int compare_entries(const void *a, const void *b)
{
    const struct flow_entry *ea = *(const struct flow_entry * const *)a;
    const struct flow_entry *eb = *(const struct flow_entry * const *)b;

    if (ea->packets < eb->packets) {
        return 1;
    }
    if (ea->packets > eb->packets) {
        return -1;
    }
    if (ea->bytes < eb->bytes) {
        return 1;
    }
    if (ea->bytes > eb->bytes) {
        return -1;
    }
    return 0;
}

void flow_table_print_top(const struct flow_table *table, size_t top_n)
{
    if (table == NULL || table->entries == NULL || table->count == 0) {
        printf("No flows recorded.\n");
        return;
    }

    struct flow_entry **used = calloc(table->count, sizeof(*used));
    if (used == NULL) {
        fprintf(stderr, "failed to allocate flow sorting buffer\n");
        return;
    }

    size_t n = 0;
    for (size_t i = 0; i < table->capacity; i++) {
        if (table->entries[i].used) {
            used[n++] = &table->entries[i];
        }
    }

    qsort(used, n, sizeof(*used), compare_entries);

    if (top_n > n) {
        top_n = n;
    }

    printf("\nTop flows:\n");
    for (size_t i = 0; i < top_n; i++) {
        char src[16];
        char dst[16];
        const struct flow_entry *entry = used[i];

        format_ipv4(entry->key.src_ip, src, sizeof(src));
        format_ipv4(entry->key.dst_ip, dst, sizeof(dst));
        printf("  %s:%u -> %s:%u %-3s packets=%llu bytes=%llu\n",
               src,
               (unsigned)entry->key.src_port,
               dst,
               (unsigned)entry->key.dst_port,
               protocol_name(entry->key.proto),
               (unsigned long long)entry->packets,
               (unsigned long long)entry->bytes);
    }

    free(used);
}
