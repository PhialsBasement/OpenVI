#include "swap_core.h"

#include <cstdio>

// The byte at file offset `at` in the game's buffers, or nullptr when no virtual chunk maps it.
static uint8_t *mapped_byte(const ResourceMap *map, size_t at) {
    uint64_t virt = SCRIPT_FILE_BASE + at;
    for (int i = 0; i < map->virtual_count; i++) {
        const ResourceChunk &chunk = map->chunks[i];
        if (virt < chunk.virt || virt - chunk.virt >= chunk.size) {
            continue;
        }
        return chunk.dest + (virt - chunk.virt);
    }
    return nullptr;
}

static long fail(char *error, size_t error_size, const char *reason, size_t at) {
    snprintf(error, error_size, "%s at file offset %#zx", reason, at);
    return -1;
}

long apply_swap(const ResourceMap *map, const uint8_t *orig, const uint8_t *mod, size_t length,
                char *error, size_t error_size) {
    if (map->virtual_count == 0) {
        return fail(error, error_size, "the resource map has no virtual chunk", 0);
    }
    for (size_t at = 0; at < length; at++) {
        if (orig[at] == mod[at]) {
            continue;
        }
        const uint8_t *game = mapped_byte(map, at);
        if (!game) {
            return fail(error, error_size, "no chunk maps a changed byte", at);
        }
        if (*game != orig[at]) {
            return fail(error, error_size, "the game's byte differs from the original file", at);
        }
    }
    long written = 0;
    for (size_t at = 0; at < length; at++) {
        if (orig[at] == mod[at]) {
            continue;
        }
        *mapped_byte(map, at) = mod[at];
        written++;
    }
    return written;
}
