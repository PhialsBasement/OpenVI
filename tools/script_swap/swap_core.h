// Patches a script image in the game's chunk buffers before the loader relocates it.
// Platform-free so it can be tested on its own (test_swap_core.cpp).
#pragma once
#include <cstddef>
#include <cstdint>

// The resource map the script store's place call receives (Xbox sub_142994AA0, PS5 sub_6E3CD00):
// virtual chunks first, then physical ones; `virt` is the file's own address (FILE_BASE + offset).
struct ResourceChunk {
    uint64_t virt;
    uint8_t *dest;
    uint64_t size;
};

struct ResourceMap {
    uint8_t virtual_count;
    uint8_t physical_count;
    uint8_t pad[6];
    uint8_t *root;
    ResourceChunk chunks[1];
};

const uint64_t SCRIPT_FILE_BASE = 0x50000000ull;
const size_t SCRIPT_NAME_AT = 0x10;   // u32 name hash in the program header

// Writes every byte where `mod` differs from `orig` into the map's chunks. Before writing anything it
// checks that each of those bytes is mapped and still holds `orig`'s value, so a different game file
// is never patched. Returns the number of bytes written, or -1 with a reason in `error`.
long apply_swap(const ResourceMap *map, const uint8_t *orig, const uint8_t *mod, size_t length,
                char *error, size_t error_size);
