// g++ -std=c++17 -Wall -o /tmp/test_swap_core test_swap_core.cpp swap_core.cpp && /tmp/test_swap_core
#include "swap_core.h"

#include <cstdio>
#include <cstring>
#include <vector>

// A file laid out like the finale: a 64 KiB-multiple first chunk and a tail chunk.
static const size_t FIRST_CHUNK_SIZE = 0x30000;
static const size_t TAIL_CHUNK_SIZE = 0x9140;
static const size_t FILE_SIZE = FIRST_CHUNK_SIZE + TAIL_CHUNK_SIZE;
static const size_t CHANGE_IN_FIRST = 0x863;           // the start-stage constant's offset
static const size_t CHANGE_IN_TAIL = 0x30010;          // a byte past the chunk boundary

static int failures = 0;

static void expect(bool ok, const char *what) {
    printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    failures += !ok;
}

struct Fixture {
    std::vector<uint8_t> orig, mod, first, tail;
    alignas(8) uint8_t map_bytes[sizeof(ResourceMap) + sizeof(ResourceChunk)];
    ResourceMap *map = reinterpret_cast<ResourceMap *>(map_bytes);

    Fixture() : orig(FILE_SIZE), mod(FILE_SIZE) {
        for (size_t i = 0; i < FILE_SIZE; i++) {
            orig[i] = (uint8_t)(i * 7);
        }
        mod = orig;
        mod[CHANGE_IN_FIRST] ^= 0xFF;
        mod[CHANGE_IN_TAIL] ^= 0xFF;
        // The game's buffers start as copies of the original file, in two separate allocations.
        first.assign(orig.begin(), orig.begin() + FIRST_CHUNK_SIZE);
        tail.assign(orig.begin() + FIRST_CHUNK_SIZE, orig.end());
        memset(map_bytes, 0, sizeof(map_bytes));
        map->virtual_count = 2;
        map->root = first.data();
        map->chunks[0] = {SCRIPT_FILE_BASE, first.data(), FIRST_CHUNK_SIZE};
        map->chunks[1] = {SCRIPT_FILE_BASE + FIRST_CHUNK_SIZE, tail.data(), TAIL_CHUNK_SIZE};
    }

    bool buffers_equal(const std::vector<uint8_t> &image) const {
        return memcmp(first.data(), image.data(), FIRST_CHUNK_SIZE) == 0 &&
               memcmp(tail.data(), image.data() + FIRST_CHUNK_SIZE, TAIL_CHUNK_SIZE) == 0;
    }
};

static void writes_changes_into_both_chunks() {
    Fixture f;
    char error[128] = "";
    long written = apply_swap(f.map, f.orig.data(), f.mod.data(), FILE_SIZE, error, sizeof(error));
    const long expected_written = 2;   // one changed byte per chunk
    expect(written == expected_written && f.buffers_equal(f.mod), "changed bytes land in both chunks");
}

static void refuses_a_different_game_file() {
    Fixture f;
    f.tail[CHANGE_IN_TAIL - FIRST_CHUNK_SIZE] ^= 0x01;   // the game holds another version of the file
    std::vector<uint8_t> game_before = f.orig;
    game_before[CHANGE_IN_TAIL] ^= 0x01;
    char error[128] = "";
    long written = apply_swap(f.map, f.orig.data(), f.mod.data(), FILE_SIZE, error, sizeof(error));
    expect(written == -1 && f.buffers_equal(game_before), "a different game file is refused, nothing written");
    printf("      reason: %s\n", error);
}

static void refuses_an_unmapped_change() {
    Fixture f;
    f.map->chunks[1].size = 0x10;   // the tail chunk no longer covers CHANGE_IN_TAIL
    char error[128] = "";
    long written = apply_swap(f.map, f.orig.data(), f.mod.data(), FILE_SIZE, error, sizeof(error));
    expect(written == -1 && f.buffers_equal(f.orig), "a change no chunk maps is refused, nothing written");
    printf("      reason: %s\n", error);
}

int main() {
    writes_changes_into_both_chunks();
    refuses_a_different_game_file();
    refuses_an_unmapped_change();
    printf("%s\n", failures ? "FAILED" : "ALL OK");
    return failures != 0;
}
