// ScriptSwap.asi: a ViceHook plugin that runs modified story scripts. It hooks the script store's place
// call (slot 3 of the ScriptStore vtable), which every streamed-in script goes through before the loader
// relocates it. When ScriptSwap\<hash>.mod.bin exists for the script being placed, the bytes where it
// differs from ScriptSwap\<hash>.orig.bin are written into the game's buffers (swap_core). The files are
// read on every load, so a new mod build takes effect the next time the mission starts.
// Limit: the mod must keep the original's size and chunk layout (see README.md).
#include "natives.h"
#include "swap_core.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

static const uint32_t XBOX_1_0_2_1 = 1794606036;      // PE timestamp, getGameVersion()
static const uintptr_t PLACE_SLOT_RVA = 0x6309068;    // off_146309050 slot 3 (ScriptStore vtable)
static const uintptr_t PLACE_RVA = 0x2994AA0;         // sub_142994AA0, the slot's stock target
static const long MAX_SCRIPT_BYTES = 16 << 20;

typedef int64_t (*PlaceFn)(int64_t store, int64_t index, uint64_t *args);

static PlaceFn g_original_place = nullptr;
static char g_folder[MAX_PATH];                       // "...\ScriptSwap\"
static char g_report[320];
static std::atomic<unsigned> g_report_count{0};
static std::atomic<unsigned> g_swap_count{0};         // mods swapped in; each restarts the new scripts
static std::atomic<uint32_t> g_swapped_hash{0};       // the script the last swap went into

static void report(const char *text) {
    snprintf(g_report, sizeof(g_report), "ScriptSwap: %s", text);
    g_report_count++;
}

static bool read_file(const char *path, std::vector<uint8_t> *out) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        return false;
    }
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    bool ok = size > 0 && size <= MAX_SCRIPT_BYTES;
    if (ok) {
        out->resize((size_t)size);
        ok = fread(out->data(), 1, out->size(), file) == out->size();
    }
    fclose(file);
    return ok;
}

// Applies ScriptSwap\<hash>.mod.bin to the script being placed, if there is one.
static void swap_if_modded(const ResourceMap *map) {
    uint32_t hash;
    memcpy(&hash, map->root + SCRIPT_NAME_AT, sizeof(hash));
    char mod_path[MAX_PATH], orig_path[MAX_PATH], text[256], error[160];
    snprintf(mod_path, sizeof(mod_path), "%s%08x.mod.bin", g_folder, hash);
    snprintf(orig_path, sizeof(orig_path), "%s%08x.orig.bin", g_folder, hash);
    std::vector<uint8_t> mod, orig;
    if (!read_file(mod_path, &mod)) {
        return;
    }
    if (!read_file(orig_path, &orig) || orig.size() != mod.size()) {
        snprintf(text, sizeof(text), "%08x: %08x.orig.bin is missing or not the mod's size: not swapped", hash, hash);
        report(text);
        return;
    }
    long written = apply_swap(map, orig.data(), mod.data(), mod.size(), error, sizeof(error));
    if (written < 0) {
        snprintf(text, sizeof(text), "%08x not swapped: %s", hash, error);
    } else {
        snprintf(text, sizeof(text), "%08x swapped (%ld bytes changed)", hash, written);
        g_swapped_hash = hash;
        g_swap_count++;
    }
    report(text);
}

static int64_t hooked_place(int64_t store, int64_t index, uint64_t *args) {
    const ResourceMap *map = args ? reinterpret_cast<const ResourceMap *>(args[0]) : nullptr;
    if (map && map->root) {
        swap_if_modded(map);
    }
    return g_original_place(store, index, args);
}

// The ScriptStore object (qword_149DD7BC8); field offsets from its find-by-hash sub_141D3D110.
static const uintptr_t STORE_RVA = 0x9DD7BC8;
static const size_t STORE_SLOTS = 0x38, STORE_STRIDE = 0x40;
static const size_t STORE_ENTRIES = 0x80, STORE_BUCKETS = 0x90, STORE_BUCKET_COUNT = 0x98;
static const uint32_t SLOT_MASK = 0x3FFFFF, NO_ENTRY = 0xFFFFFFFF;
static const int MAX_CHAIN = 256;
static const size_t CHUNK = 0x10000;

// The store's slot record for this script hash (+0 = program), or nullptr when the hash has no entry.
static uint8_t *store_record(uint32_t hash) {
    uint8_t *store = static_cast<uint8_t *>(getGameBase()) + STORE_RVA;
    const uint32_t *buckets = *reinterpret_cast<uint32_t **>(store + STORE_BUCKETS);
    uint32_t count = *reinterpret_cast<uint32_t *>(store + STORE_BUCKET_COUNT);
    const uint32_t *entries = *reinterpret_cast<uint32_t **>(store + STORE_ENTRIES);
    uint8_t *slots = *reinterpret_cast<uint8_t **>(store + STORE_SLOTS);
    uint32_t stride = *reinterpret_cast<uint32_t *>(store + STORE_STRIDE);
    if (!buckets || !entries || !slots || count == 0) {
        return nullptr;
    }
    uint32_t index = buckets[hash % count];
    for (int n = 0; n < MAX_CHAIN && index != NO_ENTRY; n++) {
        const uint32_t *entry = entries + 3 * index;   // {hash, slot word, next}
        if (entry[0] == hash) {
            return slots + (size_t)(entry[1] & SLOT_MASK) * stride;
        }
        index = entry[2];
    }
    return nullptr;
}

// The program the store holds for this script hash, or nullptr when it is not loaded.
static uint8_t *resident_program(uint32_t hash) {
    uint8_t *record = store_record(hash);
    uint8_t *program = record ? *reinterpret_cast<uint8_t **>(record) : nullptr;
    if (!program) {
        return nullptr;
    }
    uint32_t name;
    memcpy(&name, program + SCRIPT_NAME_AT, sizeof(name));
    return name == hash ? program : nullptr;
}

// Bytes of the first chunk: a 64 KiB multiple below the tail chunk, or the whole file (scrasm layout).
static size_t first_chunk_size(size_t size) {
    size_t tail = size % CHUNK;
    return size > CHUNK && tail ? size - tail : size;
}

// Applies ScriptSwap\<hash>.mod.bin to the copy of that script already loaded (in-place mods only).
static void patch_resident(uint32_t hash, const char *mod_path) {
    char orig_path[MAX_PATH], text[256], error[160];
    snprintf(orig_path, sizeof(orig_path), "%s%08x.orig.bin", g_folder, hash);
    std::vector<uint8_t> mod, orig;
    uint8_t *program = resident_program(hash);
    if (!program || !read_file(mod_path, &mod) || !read_file(orig_path, &orig) || orig.size() != mod.size()) {
        return;
    }
    alignas(8) uint8_t map_bytes[sizeof(ResourceMap)] = {};
    ResourceMap *map = reinterpret_cast<ResourceMap *>(map_bytes);
    map->virtual_count = 1;
    map->root = program;
    map->chunks[0] = {SCRIPT_FILE_BASE, program, first_chunk_size(orig.size())};
    size_t first_change = 0;
    while (first_change < orig.size() && orig[first_change] == mod[first_change]) {
        first_change++;
    }
    if (first_change == orig.size() || (first_change < map->chunks[0].size && program[first_change] == mod[first_change])) {
        return;   // nothing to change, or already applied
    }
    long written = apply_swap(map, orig.data(), mod.data(), mod.size(), error, sizeof(error));
    if (written < 0) {
        snprintf(text, sizeof(text), "%08x (loaded) not patched: %s", hash, error);
    } else {
        snprintf(text, sizeof(text), "%08x (loaded) patched in memory (%ld bytes changed)", hash, written);
    }
    char line[300];
    snprintf(line, sizeof(line), "ScriptSwap: %s", text);
    showNotification(line);
    logLine(line);
}

static void patch_resident_scripts() {
    char pattern[MAX_PATH], path[MAX_PATH];
    snprintf(pattern, sizeof(pattern), "%s*.mod.bin", g_folder);
    WIN32_FIND_DATAA found;
    HANDLE search = FindFirstFileA(pattern, &found);
    if (search == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        uint32_t hash;
        if (sscanf(found.cFileName, "%8x.mod.bin", &hash) != 1) {
            continue;
        }
        snprintf(path, sizeof(path), "%s%s", g_folder, found.cFileName);
        patch_resident(hash, path);
    } while (FindNextFileA(search, &found));
    FindClose(search);
}

// Game-state maps (sub_140ADE020, sub_140A31520): {u32 group count, u32 size, groups*}; a group is 16 control
// bytes (top bit set = empty) then 16 entries of ENTRY bytes, the state hash first.
struct GameStateMap {
    uintptr_t rva;
    size_t entry;
    const char *name;
};
static const GameStateMap GAME_STATE_MAPS[] = {
    {0x7BC5D00, 8, "requests {state, thread}"},
    {0x7BC5D10, 24, "requests (24-byte)"},
    {0x7BC5D20, 8, "requests (8-byte, second map)"},
    {0x7BC5D50, 32, "active set"},
};
static const uint64_t GET_HASH_OF_THREAD = 0x6B56EBD5447CE98Cull;   // _GET_HASH_OF_THREAD (0x03e88c40)
static const uint32_t WATCHED_STATE = 0xDB42D8AE;                   // blocks the character switch (s151c000 C743 bit 1)
static const size_t GROUP_SLOTS = 16;

static uint32_t thread_hash(uint32_t thread) {
    nativeInit(GET_HASH_OF_THREAD);
    nativePush64(thread);
    return (uint32_t)nativeCall()[0];
}

// Logs every game-state map entry for `state`, with the script hash of the entry's second word as a thread id.
static void log_state_requesters(uint32_t state) {
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    char line[256];
    for (const GameStateMap &map : GAME_STATE_MAPS) {
        uint32_t groups = *reinterpret_cast<uint32_t *>(base + map.rva);
        uint8_t *data = *reinterpret_cast<uint8_t **>(base + map.rva + 8);
        if (!data || groups == 0 || groups > (1u << 20)) {
            continue;
        }
        size_t group_size = GROUP_SLOTS + GROUP_SLOTS * map.entry;
        for (uint32_t g = 0; g < groups; g++) {
            uint8_t *group = data + (size_t)g * group_size;
            for (size_t i = 0; i < GROUP_SLOTS; i++) {
                uint32_t words[2];
                if (group[i] & 0x80) {
                    continue;
                }
                memcpy(words, group + GROUP_SLOTS + i * map.entry, sizeof(words));
                if (words[0] != state) {
                    continue;
                }
                snprintf(line, sizeof(line), "ScriptSwap: state %08x in %s: word2 %u (as thread: script %08x)",
                         state, map.name, words[1], thread_hash(words[1]));
                logLine(line);
                showNotification(line);
            }
        }
    }
}

// Diagnostic: s151c000's character-switch controllers and their block masks, found as script objects whose
// header (+0) points at their class record (program +0x30 class table, 136-byte records).
static const uint32_t STORY_MANAGER = 0x0E8E47D1;   // s151c000
static const size_t CLASS_TABLE_AT = 0x30, CLASS_RECORD_SIZE = 136;
struct WatchedClass {
    uint32_t id;
    const char *name;
};
static const WatchedClass WATCHED_CLASSES[] = {
    {0x1430, "switch controller C1430 (u32_54: 1 upstream, 2 together session, 8 other protagonist state)"},
    {0x743, "upstream C743 (u32_54: 1 state db42d8ae, 2 tracked character < 15, 8 flow switch-disable)"},
    {0x14f, "together session C14f (u8_10a active)"},
};
static const int MAX_OBJECTS_LOGGED = 4;

static void log_switch_controllers() {
    uint8_t *program = resident_program(STORY_MANAGER);
    char line[300];
    if (!program) {
        logLine("ScriptSwap: s151c000 not loaded: no controller dump");
        return;
    }
    uint8_t *table = *reinterpret_cast<uint8_t **>(program + CLASS_TABLE_AT);
    for (const WatchedClass &watched : WATCHED_CLASSES) {
        uint64_t record = reinterpret_cast<uint64_t>(table + watched.id * CLASS_RECORD_SIZE);
        int found = 0;
        MEMORY_BASIC_INFORMATION info;
        for (uint8_t *at = nullptr; VirtualQuery(at, &info, sizeof(info)) == sizeof(info);
             at = static_cast<uint8_t *>(info.BaseAddress) + info.RegionSize) {
            if (info.State != MEM_COMMIT || info.Protect != PAGE_READWRITE) {
                continue;
            }
            uint64_t *word = static_cast<uint64_t *>(info.BaseAddress);
            size_t words = info.RegionSize / sizeof(uint64_t);
            for (size_t i = 0; i + 0x20 < words && found < MAX_OBJECTS_LOGGED; i++) {
                if (word[i] != record) {
                    continue;
                }
                uint8_t *object = reinterpret_cast<uint8_t *>(word + i);
                uint32_t mask;
                memcpy(&mask, object + 0x54, sizeof(mask));
                snprintf(line, sizeof(line), "ScriptSwap: %s at %p: u32_54 = %#x, u8_10a = %u", watched.name,
                         (void *)object, mask, object[0x10a]);
                logLine(line);
                found++;
            }
        }
        if (!found) {
            snprintf(line, sizeof(line), "ScriptSwap: no object of class %#x found (header is not the class record?)",
                     watched.id);
            logLine(line);
        }
    }
}

// Active game-state set (xmmword_147BC5D50): 528-byte groups, 32-byte entries
// {+0 state, +4 requester, +8 mode from parents, +16 parent set {u32 groups, u32 size, groups*}};
// parent-set groups are 80 bytes: 16 control bytes then 16 u32 parent states.
static const uintptr_t ACTIVE_STATES_RVA = 0x7BC5D50;
static const size_t ACTIVE_ENTRY = 32, PARENT_GROUP = 80;

static const uint8_t *active_entry(uint32_t state) {
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    uint32_t groups = *reinterpret_cast<uint32_t *>(base + ACTIVE_STATES_RVA);
    uint8_t *data = *reinterpret_cast<uint8_t **>(base + ACTIVE_STATES_RVA + 8);
    for (uint32_t g = 0; data && g < groups && g < (1u << 20); g++) {
        uint8_t *group = data + (size_t)g * (GROUP_SLOTS + GROUP_SLOTS * ACTIVE_ENTRY);
        for (size_t i = 0; i < GROUP_SLOTS; i++) {
            const uint8_t *entry = group + GROUP_SLOTS + i * ACTIVE_ENTRY;
            if (!(group[i] & 0x80) && *reinterpret_cast<const uint32_t *>(entry) == state) {
                return entry;
            }
        }
    }
    return nullptr;
}

static void log_state_parents(uint32_t state, int depth) {
    char line[400];
    const uint8_t *entry = active_entry(state);
    if (!entry) {
        snprintf(line, sizeof(line), "ScriptSwap: %*sstate %08x not active", depth * 2, "", state);
        logLine(line);
        return;
    }
    const uint32_t *w = reinterpret_cast<const uint32_t *>(entry);
    uint32_t groups = w[4];
    const uint8_t *parents = *reinterpret_cast<uint8_t *const *>(entry + 24);
    int n = snprintf(line, sizeof(line), "ScriptSwap: %*sstate %08x active: requester %d mode %u w3 %#x parents:",
                     depth * 2, "", state, (int)w[1], w[2], w[3]);
    uint32_t found[16];
    int count = 0;
    for (uint32_t g = 0; parents && g < groups && g < 64; g++) {
        const uint8_t *group = parents + (size_t)g * PARENT_GROUP;
        for (size_t i = 0; i < GROUP_SLOTS; i++) {
            if (group[i] & 0x80) {
                continue;
            }
            uint32_t parent = *reinterpret_cast<const uint32_t *>(group + GROUP_SLOTS + 4 * i);
            n += snprintf(line + n, sizeof(line) - n > 0 ? sizeof(line) - n : 0, " %08x", parent);
            if (count < 16) {
                found[count++] = parent;
            }
        }
    }
    logLine(line);
    for (int k = 0; depth < 1 && k < count; k++) {
        log_state_parents(found[k], depth + 1);
    }
}

// New scripts (ScriptSwap\new\*.bin): the PS5 injector's path with the Xbox functions.
typedef uint8_t *(*AllocFn)(uint64_t align, uint64_t size);          // sub_144D9C140 -> allocator(size, align)
typedef uint32_t *(*AddSlotFn)(uint8_t *store, uint32_t *slot_word, uint32_t hash);
typedef uint32_t (*StartFn)(uint32_t hash, void *args);              // sub_1429DE990: store lookup, thread
static const uintptr_t ALLOC_RVA = 0x4D9C140;
static const uintptr_t ADD_SLOT_RVA = 0x2994200;                     // ScriptStore vtable slot 28
static const uintptr_t START_RVA = 0x29DE990;
static const size_t RECORD_LOADED = 0x20;                            // 1 in every resident record (PS5, live)
static const size_t HEADER_TYPE = 0x18, HEADER_CODE = 0xE8;
static const uint16_t SCRIPT_TYPE = 0x6F;
static const size_t MAP_AREA = 0x80;                                 // resource map 48, loader args 24, start args 32
static const size_t MAP_AT = 0x00, LOADER_ARGS_AT = 0x30, START_ARGS_AT = 0x48;
static const long MAX_NEW_SCRIPT = 1 << 20;

// The loader (sub_143E09470) resolves every page-table library through off_146C32280, which holds the
// ScriptStore's library view (sub_1429918F0); its lookup sub_1452FFC80 is the store's program by hash.
// It faults on a library that isn't resident, so check them first.
static const size_t HEADER_PAGES = 0x148, HEADER_PAGE_COUNT = 0x144;
static const size_t PAGE_SIZE = 24, PAGE_NAME_AT = 8;                // page 0 is the program itself
static const uint32_t MAX_PAGES = 64;
static const uint32_t BAD_PAGE_TABLE = 0xFFFFFFFF;

// The first library the image imports that isn't resident in the ScriptStore, 0 when all are,
// or BAD_PAGE_TABLE when the page table lies outside the image.
static uint32_t missing_library(const std::vector<uint8_t> &image) {
    uint64_t pages;
    uint32_t count;
    memcpy(&pages, image.data() + HEADER_PAGES, sizeof(pages));
    memcpy(&count, image.data() + HEADER_PAGE_COUNT, sizeof(count));
    pages -= SCRIPT_FILE_BASE;
    if (count > MAX_PAGES || pages > image.size() || image.size() - pages < (uint64_t)count * PAGE_SIZE) {
        return BAD_PAGE_TABLE;
    }
    for (uint32_t page = 1; page < count; page++) {
        uint32_t name;
        memcpy(&name, image.data() + pages + page * PAGE_SIZE + PAGE_NAME_AT, sizeof(name));
        uint8_t *record = store_record(name);
        if (!record || !*reinterpret_cast<uint8_t **>(record)) {
            return name;
        }
    }
    return 0;
}

// Stopping a thread the way the story flow's run-script node does (sub_142F5A150): it reads the thread
// id the start call returned at node +24 (a1[6] in sub_142F5A200) and, if the thread is alive, runs its
// kill (vtable slot 10, sub_14159D6F0: the thread's full cleanup).
typedef char (*StopFn)(void *node);
static const uintptr_t STOP_RVA = 0x2F5A150;
static const size_t NODE_THREAD_AT = 24, NODE_SIZE = 32;

// The threads this plugin started, and the swap round each was started in.
struct NewThread {
    uint32_t hash;
    uint32_t thread;
    unsigned round;
    uint32_t previous;         // the thread this one replaced (diagnostic: is it gone?)
};
static const int MAX_NEW_SCRIPTS = 16;
static const unsigned ADOPTED_ROUND = 0xFFFFFFFF;   // a thread found running at load: replaced on the next swap
static NewThread g_new_threads[MAX_NEW_SCRIPTS];
static int g_new_thread_count = 0;

static NewThread *new_thread_of(uint32_t hash) {
    for (int i = 0; i < g_new_thread_count; i++) {
        if (g_new_threads[i].hash == hash) {
            return &g_new_threads[i];
        }
    }
    return nullptr;
}

static void remember_thread(uint32_t hash, uint32_t thread, unsigned round) {
    NewThread *known = new_thread_of(hash);
    if (!known && g_new_thread_count < MAX_NEW_SCRIPTS) {
        known = &g_new_threads[g_new_thread_count++];
    }
    if (known) {
        uint32_t previous = known->hash == hash ? known->thread : 0;
        *known = {hash, thread, round, previous};
    }
}

// Diagnostic: the state byte (+836) of a script thread by id, through the lookups the stop routine uses
// (sub_1454BFED0 id -> handle, sub_144F61F30 handle -> thread); -1 when the id resolves to no thread.
typedef void (*ResolveThreadFn)(uint32_t *out, uint32_t id);
typedef uint8_t *(*ThreadOfFn)(uint32_t handle);
static const uintptr_t RESOLVE_THREAD_RVA = 0x54BFED0, THREAD_OF_RVA = 0x4F61F30;
static const size_t THREAD_STATE_AT = 836;
static const uint8_t THREAD_DEAD = 7;

static int thread_state(uint32_t thread) {
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    uint32_t handle = 0;
    reinterpret_cast<ResolveThreadFn>(base + RESOLVE_THREAD_RVA)(&handle, thread);
    uint8_t *record = handle ? reinterpret_cast<ThreadOfFn>(base + THREAD_OF_RVA)(handle) : nullptr;
    return record ? record[THREAD_STATE_AT] : -1;
}

// Diagnostic: logs, when it changes, each new script's decor-reported state (DECOR_GET_INT(player, hash),
// written by the script as 100 + state) and the state bytes of its thread and the thread it replaced.
static void log_new_scripts() {
    static char last[MAX_NEW_SCRIPTS][160];
    for (int i = 0; i < g_new_thread_count; i++) {
        const NewThread &known = g_new_threads[i];
        int reported = DECORATOR::DECOR_GET_INT(PLAYER::PLAYER_PED_ID(), (int)known.hash);
        char line[160];
        snprintf(line, sizeof(line), "ScriptSwap: new script %08x reports %d; thread %u state %d, replaced thread %u state %d",
                 known.hash, reported, known.thread, thread_state(known.thread), known.previous,
                 known.previous ? thread_state(known.previous) : -1);
        if (strcmp(line, last[i]) == 0) {
            continue;
        }
        strcpy(last[i], line);
        logLine(line);
    }
}

static void stop_thread(uint32_t thread) {
    alignas(8) uint8_t node[NODE_SIZE] = {};
    memcpy(node + NODE_THREAD_AT, &thread, sizeof(thread));
    reinterpret_cast<StopFn>(static_cast<uint8_t *>(getGameBase()) + STOP_RVA)(node);
}

// Stops every thread this plugin started (a mission load is replacing them).
static void stop_new_threads() {
    char line[120];
    for (int i = 0; i < g_new_thread_count; i++) {
        stop_thread(g_new_threads[i].thread);
        snprintf(line, sizeof(line), "ScriptSwap: new script %08x: stopped thread %u", g_new_threads[i].hash,
                 g_new_threads[i].thread);
        logLine(line);
    }
}

// The engine's thread map (xmmword_1498C1840, read by sub_144F61F30): capacity, count, then entries
// {u32 id, u32 pad, u64 thread}. A thread's program is at +624, the program's name hash at +0x10.
static const uintptr_t THREAD_MAP_RVA = 0x98C1840;
static const size_t THREAD_MAP_ENTRIES_AT = 8, THREAD_ENTRY_SIZE = 16, THREAD_ENTRY_AT = 8;
static const size_t THREAD_PROGRAM_AT = 624;
static const uint32_t MAX_THREAD_MAP = 4096;

// The id of a live thread (state not 7) running the script `hash`, or 0.
static uint32_t script_thread(uint32_t hash) {
    uint8_t *map = static_cast<uint8_t *>(getGameBase()) + THREAD_MAP_RVA;
    uint32_t capacity = *reinterpret_cast<uint32_t *>(map);
    uint8_t *entries = *reinterpret_cast<uint8_t **>(map + THREAD_MAP_ENTRIES_AT);
    if (!entries || capacity > MAX_THREAD_MAP) {
        return 0;
    }
    for (uint32_t i = 0; i < capacity; i++) {
        uint8_t *entry = entries + i * THREAD_ENTRY_SIZE;
        uint32_t id = *reinterpret_cast<uint32_t *>(entry);
        uint8_t *thread = *reinterpret_cast<uint8_t **>(entry + THREAD_ENTRY_AT);
        if (id == 0 || !thread || thread[THREAD_STATE_AT] == THREAD_DEAD) {
            continue;
        }
        uint8_t *program = *reinterpret_cast<uint8_t **>(thread + THREAD_PROGRAM_AT);
        if (program && *reinterpret_cast<uint32_t *>(program + SCRIPT_NAME_AT) == hash) {
            return id;
        }
    }
    return 0;
}

// Copies the image into engine memory and runs the loader on it; nullptr (logged) when that fails.
static uint8_t *place_image(const std::vector<uint8_t> &image, uint32_t hash) {
    char line[200];
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    size_t size = (image.size() + 15) & ~(size_t)15;
    uint8_t *buf = reinterpret_cast<AllocFn>(base + ALLOC_RVA)(16, size + MAP_AREA);
    if (!buf) {
        logLine("ScriptSwap: the engine allocator returned nothing");
        return nullptr;
    }
    memset(buf, 0, size + MAP_AREA);
    memcpy(buf, image.data(), image.size());
    ResourceMap *map = reinterpret_cast<ResourceMap *>(buf + size + MAP_AT);
    map->virtual_count = 1;
    map->root = buf;
    map->chunks[0] = {SCRIPT_FILE_BASE, buf, image.size()};
    uint64_t *loader_args = reinterpret_cast<uint64_t *>(buf + size + LOADER_ARGS_AT);
    loader_args[0] = reinterpret_cast<uint64_t>(map);
    reinterpret_cast<PlaceFn>(base + PLACE_RVA)(0, 0, loader_args);
    uint8_t *code = *reinterpret_cast<uint8_t **>(buf + HEADER_CODE);
    if (!*reinterpret_cast<uint64_t *>(buf) || code < buf || code >= buf + image.size()) {
        snprintf(line, sizeof(line), "ScriptSwap: the loader didn't finish %08x (code %p)", hash, (void *)code);
        logLine(line);
        return nullptr;
    }
    return buf;
}

// Points the store's record for `hash` at `program` (adding the record if needed) and starts a thread.
static void register_and_start(uint32_t hash, uint8_t *program, size_t image_size, unsigned round) {
    char line[200];
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    uint8_t *record = store_record(hash);
    if (!record) {
        uint32_t word = 0;
        reinterpret_cast<AddSlotFn>(base + ADD_SLOT_RVA)(base + STORE_RVA, &word, hash);
        record = store_record(hash);
    }
    if (!record) {
        snprintf(line, sizeof(line), "ScriptSwap: AddSlot didn't put %08x in the store", hash);
        logLine(line);
        return;
    }
    *reinterpret_cast<uint8_t **>(record) = program;
    *reinterpret_cast<uint32_t *>(record + RECORD_LOADED) = 1;
    size_t size = (image_size + 15) & ~(size_t)15;
    uint32_t thread = reinterpret_cast<StartFn>(base + START_RVA)(hash, program + size + START_ARGS_AT);
    remember_thread(hash, thread, round);
    snprintf(line, sizeof(line), "ScriptSwap: new script %08x loaded at %p, thread %u", hash, (void *)program, thread);
    logLine(line);
    showNotification(line);
}

// Loads one new script from disk and starts it. A copy this plugin started in an earlier swap round is
// stopped and replaced, so every mission (re)load runs the current file from its start.
// Returns true while it waits for a library to be loaded; `report` logs the waiting and skipped cases.
static bool start_new_script(const char *path, bool report, unsigned round) {
    char line[300];
    std::vector<uint8_t> image;
    if (!read_file(path, &image) || image.size() < 0x200 || (long)image.size() > MAX_NEW_SCRIPT) {
        snprintf(line, sizeof(line), "ScriptSwap: new script %s unreadable or of a bad size", path);
        logLine(line);
        return false;
    }
    uint32_t hash;
    uint16_t type;
    memcpy(&hash, image.data() + SCRIPT_NAME_AT, sizeof(hash));
    memcpy(&type, image.data() + HEADER_TYPE, sizeof(type));
    if (type != SCRIPT_TYPE) {
        snprintf(line, sizeof(line), "ScriptSwap: %s is not a script image (type %#x)", path, type);
        logLine(line);
        return false;
    }
    NewThread *known = new_thread_of(hash);
    if (resident_program(hash) && !known) {   // started by an earlier ScriptSwap (Insert): adopt its thread
        uint32_t running = script_thread(hash);
        remember_thread(hash, running, ADOPTED_ROUND);
        snprintf(line, sizeof(line), "ScriptSwap: new script %08x already running as thread %u; the next mission load replaces it",
                 hash, running);
        logLine(line);
        return false;
    }
    if (resident_program(hash) && known->round == round) {
        if (report) {
            snprintf(line, sizeof(line), "ScriptSwap: new script %08x already loaded", hash);
            logLine(line);
        }
        return false;
    }
    uint32_t missing = missing_library(image);
    if (missing == BAD_PAGE_TABLE) {
        snprintf(line, sizeof(line), "ScriptSwap: %s has a page table outside the image", path);
        logLine(line);
        return false;
    }
    if (missing) {
        if (report) {
            snprintf(line, sizeof(line), "ScriptSwap: new script %08x waits for library %08x", hash, missing);
            logLine(line);
        }
        return true;
    }
    if (known) {
        stop_thread(known->thread);
        snprintf(line, sizeof(line), "ScriptSwap: new script %08x: stopped thread %u to load it again", hash, known->thread);
        logLine(line);
    }
    uint8_t *program = place_image(image, hash);
    if (program) {
        register_and_start(hash, program, image.size(), round);
    }
    return false;
}

// Starts every ScriptSwap\new\*.bin for this swap round; returns true while any waits for a library.
static bool start_new_scripts(bool report, unsigned round) {
    char pattern[MAX_PATH], path[MAX_PATH];
    snprintf(pattern, sizeof(pattern), "%snew\\*.bin", g_folder);
    WIN32_FIND_DATAA found;
    HANDLE search = FindFirstFileA(pattern, &found);
    if (search == INVALID_HANDLE_VALUE) {
        return false;
    }
    bool waiting = false;
    do {
        snprintf(path, sizeof(path), "%snew\\%s", g_folder, found.cFileName);
        waiting |= start_new_script(path, report, round);
    } while (FindNextFileA(search, &found));
    FindClose(search);
    return waiting;
}

static PlaceFn *g_slot = nullptr;

static void write_slot(PlaceFn value) {
    DWORD old_protect;
    VirtualProtect(g_slot, sizeof(*g_slot), PAGE_READWRITE, &old_protect);
    *g_slot = value;
    VirtualProtect(g_slot, sizeof(*g_slot), old_protect, &old_protect);
}

static bool install_hook(char *why, size_t why_size) {
    if (getGameVersion() != XBOX_1_0_2_1) {
        snprintf(why, why_size, "game build %u is not Xbox 1.0.2.1", getGameVersion());
        return false;
    }
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    PlaceFn *slot = reinterpret_cast<PlaceFn *>(base + PLACE_SLOT_RVA);
    if (reinterpret_cast<uint8_t *>(*slot) != base + PLACE_RVA) {
        snprintf(why, why_size, "the ScriptStore place slot holds %p, not the stock call", (void *)*slot);
        return false;
    }
    g_slot = slot;
    g_original_place = *slot;
    write_slot(hooked_place);
    if (*slot != hooked_place) {
        snprintf(why, why_size, "the place slot could not be written");
        return false;
    }
    return true;
}

static void say(const char *text) {
    showNotification(text);
    logLine(text);
}

// Diagnostic: the values CREATE_VEHICLE's validators check (sub_144AB82C0), logged when they change.
// Pool check sub_144AB85F0: refuses when the pool's +24 == +28, or when the ready byte is 0.
// Budget check sub_144AB8720 -> sub_141642A80: refuses unless (pool +100) + 1 + reserve < 101.
static const uintptr_t VEHICLE_POOL_RVA = 0xA922F10;                 // qword_14A922F10
static const uintptr_t VEHICLE_READY_RVA = 0xAA552D0;                // byte_14AA552D0
static const uintptr_t VEHICLE_RESERVE_RVA = 0xA4ACA50;              // dword_14A4ACA50
static const size_t POOL_A_AT = 24, POOL_B_AT = 28, POOL_COUNT_AT = 100;
static const int VEHICLE_LIMIT = 101;

static void log_vehicle_budget() {
    static char last[200];
    uint8_t *base = static_cast<uint8_t *>(getGameBase());
    uint8_t *pool = *reinterpret_cast<uint8_t **>(base + VEHICLE_POOL_RVA);
    char line[200];
    if (!pool) {
        snprintf(line, sizeof(line), "ScriptSwap: vehicle budget: no pool");
    } else {
        int a = *reinterpret_cast<int *>(pool + POOL_A_AT);
        int b = *reinterpret_cast<int *>(pool + POOL_B_AT);
        int count = *reinterpret_cast<int *>(pool + POOL_COUNT_AT);
        int reserve = *reinterpret_cast<int *>(base + VEHICLE_RESERVE_RVA);
        snprintf(line, sizeof(line),
                 "ScriptSwap: vehicle budget: ready %u, pool +24 %d +28 %d (refuses if equal), count %d + 1 + reserve %d %s %d",
                 *(base + VEHICLE_READY_RVA), a, b, count, reserve,
                 count + 1 + reserve < VEHICLE_LIMIT ? "<" : ">= (refuses)", VEHICLE_LIMIT);
    }
    if (strcmp(line, last) == 0) {
        return;
    }
    strcpy(last, line);
    logLine(line);
}

// Leaving the car after the Deathwish switch: the player's own exit control stays dead (the finale's
// state), but TASK_LEAVE_ANY_VEHICLE works (console test, 2026-12-13). F or the pad's Y asks for it once
// deathwish has reached its Dodo spawn (it reports 100 + state in this decor on the player).
static const int DEATHWISH_STATE_KEY = 0x4ae1a221;
static const int DEATHWISH_SPAWNING = 103;
static std::atomic<bool> g_exit_requested{false};

static void on_key(DWORD key, WORD, BYTE, BOOL, BOOL, BOOL wasDownBefore, BOOL isUpNow) {
    if ((key == 'F' || key == VK_GAMEPAD_Y) && !wasDownBefore && !isUpNow) {
        g_exit_requested = true;
    }
}

static const Hash FINALE_LUCIA = 0xdc76270a;   // the finale's named ped for Lucia
// After the escape (deathwish state 108) Camila Fuentes waits outside the VDPD in a Baller ST-D with a
// driver. Model keys are murmur3_h1 of the model name (rpf9_namehash.py: cs_camila_fuentes gives the key
// known to spawn her). Spawned once the player is near.
static const int DEATHWISH_ESCAPED = 108;
static const uint64_t CAMILA_MODEL = 0xebc26226a6ac6c9eull;   // cs_camila_fuentes
static const uint64_t DRIVER_MODEL = 0xf63449a8e51db6a3ull;   // s_m_m_aa_bouncerhigh_00
static const uint64_t CAR_MODEL = 0x40992ee4e6b8203dull;      // baller8 (Baller ST-D)
static const float VDPD_X = -782.0f, VDPD_Y = 702.0f;         // from the map, 2026-12-13
static const float VDPD_GROUND_Z = 2.85f;                     // player on that road at (-773, 711), 2026-12-13
static const float CAMILA_SPAWN_RADIUS = 250.0f;              // metres
static const int DRIVER_SEAT = -1, REAR_SEAT = 1;

static bool player_near_vdpd(Entity player) {
    Vector3 at = ENTITY::GET_ENTITY_COORDS(player, FALSE);
    float dx = at.x - VDPD_X, dy = at.y - VDPD_Y;
    return dx * dx + dy * dy < CAMILA_SPAWN_RADIUS * CAMILA_SPAWN_RADIUS;
}

static Ped spawn_seated(uint64_t model, Vector3 at, Vehicle car, int seat) {
    Ped ped;
    if (!spawnPed(model, at, 0.0f, &ped)) {
        return ped;
    }
    ENTITY::SET_ENTITY_VISIBLE(ped, TRUE);   // spawned peds come in invisible
    PED::SET_PED_INTO_VEHICLE(ped, car, seat);
    return ped;
}

static Ped g_camila;   // valid once spawned

// deathwish learns Camila is dead from this value in the player's decor 0x4c481189 (its signal key).
static const int SIGNAL_KEY = 0x4c481189;
static const int CAMILA_DEAD_SIGNAL = 0x7778;

// Signals deathwish (once) when the spawned Camila has died.
static void signal_if_camila_died() {
    if (!g_camila.valid() || !PED::IS_PED_DEAD_OR_DYING(g_camila, TRUE)) {
        return;
    }
    g_camila = Ped();
    DECORATOR::DECOR_SET_INT(PLAYER::PLAYER_PED_ID(), SIGNAL_KEY, CAMILA_DEAD_SIGNAL);
    logLine("ScriptSwap: Camila Fuentes is dead");
}

// At a fixed height: the player may arrive by air, and the ground probe native always returned false.
static void spawn_camila_party() {
    Vector3 at;
    at.x = VDPD_X;
    at.y = VDPD_Y;
    at.z = VDPD_GROUND_Z + 1.0f;
    Vehicle car;
    if (!spawnVehicle(CAR_MODEL, at, 0.0f, &car)) {
        logLine("ScriptSwap: Camila's car didn't spawn (ViceHook.log above says why); not trying again");
        return;
    }
    Ped driver = spawn_seated(DRIVER_MODEL, at, car, DRIVER_SEAT);
    Ped camila = spawn_seated(CAMILA_MODEL, at, car, REAR_SEAT);
    g_camila = camila;
    char line[160];
    snprintf(line, sizeof(line), "ScriptSwap: Camila's car at the VDPD (z %.1f): driver %s, Camila %s", at.z,
             driver.valid() ? "seated" : "failed", camila.valid() ? "seated" : "failed");
    logLine(line);
}

static bool deathwish_switched(Entity player) {
    return DECORATOR::DECOR_GET_INT(player, DEATHWISH_STATE_KEY) >= DEATHWISH_SPAWNING;
}

static void leave_vehicle_if_requested() {
    if (!g_exit_requested.exchange(false)) {
        return;
    }
    Entity player = PLAYER::PLAYER_PED_ID();
    if (!deathwish_switched(player) || !PED::IS_PED_IN_ANY_VEHICLE(player, FALSE, FALSE, TRUE)) {
        return;
    }
    TASK::TASK_LEAVE_ANY_VEHICLE(player, 0, 0);
    // Lucia is Jason's group member (deathwish) but a follower only moves when the leader enters a vehicle.
    Entity lucia = SCRIPT::VI_GET_SCRIPT_ENTITY_BY_NAME(FINALE_LUCIA);
    if (lucia.valid() && ENTITY::DOES_ENTITY_EXIST(lucia)) {
        TASK::TASK_LEAVE_ANY_VEHICLE(lucia, 0, 0);
    }
}

// The finale's cops hold their roadblock tasks: told to attack, 1 of 16 did (2026-12-13). Each ped on foot
// around the player is replaced by a new ped of the same model, position, heading and weapon, owned by no
// mission and set on the player; the original goes under the map, frozen and hidden (moving needs no owner).

// TASK_COMBAT_PED(ped, target, 0, 0, -1, 0), the scripts' usual form (707 calls); the law reason
// (0x11ca4541, 39 calls) is the police response, not an attack.
static const Hash COMBAT_REASON = 0;
static const uint64_t GET_ENTITY_MODEL_ID = 0x6DEF2C9A2589560Cull;   // the 64-bit model key spawnPed takes

static uint64_t entity_model_key(Entity entity) {
    nativeInit(GET_ENTITY_MODEL_ID);
    nativePush64(entity.a);
    nativePush64(entity.b);
    return nativeCall()[0];
}

static const float PARKED_RADIUS = 100.0f;   // metres from the map origin (x, y): where moved entities are parked

static void move_under_map(Entity entity) {
    Vector3 away;
    away.z = -300.0f;
    ENTITY::SET_ENTITY_COORDS(entity, away, FALSE, FALSE, FALSE, FALSE, -1.0f);
    ENTITY::FREEZE_ENTITY_POSITION(entity, TRUE);
    ENTITY::SET_ENTITY_VISIBLE(entity, FALSE);
}

static bool replace_with_free_cop(Entity cop, Entity player) {
    Vector3 at = ENTITY::GET_ENTITY_COORDS(cop, FALSE);
    if (at.x * at.x + at.y * at.y < PARKED_RADIUS * PARKED_RADIUS) {
        return false;   // already moved away (an earlier pass whose spawn failed)
    }
    uint64_t model = entity_model_key(cop);
    float heading = ENTITY::GET_ENTITY_HEADING(cop);
    uint32_t weapon = 0;
    WEAPON::GET_CURRENT_PED_WEAPON(cop, reinterpret_cast<Any>(&weapon), 0, FALSE);
    move_under_map(cop);
    Ped fresh;
    if (!model || !spawnPed(model, at, heading, &fresh)) {
        return false;
    }
    ENTITY::SET_ENTITY_VISIBLE(fresh, TRUE);   // spawned peds come in invisible (as Camila did)
    if (weapon) {
        giveWeapon(fresh, weapon);
    }
    TASK::TASK_COMBAT_PED(fresh, player, 0, 0, -1, COMBAT_REASON);
    return true;
}

// GET_PED_NEARBY_PEDS (sub_144BEAD50) writes a new script array object through its pointer argument:
// count at +8, element size at +16, 16-byte ped handles inline from +40. Its last argument removes one
// population type (sub_143C39730); -1 maps to type 10, which nothing has.
static const size_t ARRAY_COUNT_AT = 8, ARRAY_ELEMENT_SIZE_AT = 16, ARRAY_ELEMENTS_AT = 40;
static const uint32_t MAX_NEARBY_PEDS = 256;

static std::vector<Entity> nearby_peds(Entity center) {
    std::vector<Entity> peds;
    uint64_t array = 0;
    PED::GET_PED_NEARBY_PEDS(center, reinterpret_cast<Any>(&array), -1);
    if (!array) {
        return peds;
    }
    const uint8_t *base = reinterpret_cast<const uint8_t *>(array);
    uint32_t count = *reinterpret_cast<const uint32_t *>(base + ARRAY_COUNT_AT);
    uint32_t size = *reinterpret_cast<const uint32_t *>(base + ARRAY_ELEMENT_SIZE_AT);
    if (count > MAX_NEARBY_PEDS || size != sizeof(Entity)) {
        return peds;
    }
    peds.resize(count);
    memcpy(peds.data(), base + ARRAY_ELEMENTS_AT, count * sizeof(Entity));
    return peds;
}

// Replaces every ped around the player except Lucia, the dead and those in vehicles (pilots, drivers).
static int replace_nearby_peds(Entity player) {
    Entity lucia = SCRIPT::VI_GET_SCRIPT_ENTITY_BY_NAME(FINALE_LUCIA);
    int replaced = 0;
    for (Entity ped : nearby_peds(player)) {
        if (ped == player || ped == lucia || !ENTITY::DOES_ENTITY_EXIST(ped) || PED::IS_PED_DEAD_OR_DYING(ped, TRUE) ||
            PED::IS_PED_IN_ANY_VEHICLE(ped, FALSE, FALSE, TRUE)) {
            continue;
        }
        replaced += replace_with_free_cop(ped, player) ? 1 : 0;
    }
    return replaced;
}

// The finale's named vehicle that hits Lucia's car and flips it after the focus. Neither the finale nor
// deathwish can delete it (DELETE_VEHICLE needs its owner, sub_141D291E0) and deathwish's named lookup
// finds nothing, but from this plugin's context the lookup works and moving it needs no owner (console
// test 2026-12-13): it goes under the map origin, frozen. The stage places it again after a mission load
// (moved once 3.6 s after the swap, back on the bridge later), so this runs every frame and sends it
// away whenever it is not near the origin.
static const Hash FLIP_CAR = 0x4dc4e19c;

static void keep_flip_car_away() {
    Entity car = SCRIPT::VI_GET_SCRIPT_VEHICLE_BY_NAME(FLIP_CAR);
    if (!car.valid() || !ENTITY::DOES_ENTITY_EXIST(car)) {
        return;
    }
    Vector3 at = ENTITY::GET_ENTITY_COORDS(car, FALSE);
    if (at.x * at.x + at.y * at.y < PARKED_RADIUS * PARKED_RADIUS) {
        return;
    }
    move_under_map(car);
    char line[160];
    snprintf(line, sizeof(line), "ScriptSwap: moved the finale's flipping car (named vehicle 4dc4e19c) away from (%.1f, %.1f, %.1f)",
             at.x, at.y, at.z);
    logLine(line);
}

static bool g_hooked = false;
static char g_install_failure[160];
static const ULONGLONG NEW_SCRIPT_RETRY_MS = 1000;   // how often a new script waiting for libraries retries
// After a mission swap, new scripts start this long after the mission's thread exists: started during the
// checkpoint load, deathwish's main ran but its tick never did (ViceTrace, 2026-12-13).
static const ULONGLONG AFTER_LOAD_MS = 3000;

static void scriptMain() {
    char text[400];
    if (!g_hooked) {
        snprintf(text, sizeof(text), "ScriptSwap: not active: %s", g_install_failure);
        say(text);
        for (;;) {
            WAIT(1000);
        }
    }
    snprintf(text, sizeof(text), "ScriptSwap: active, mods from %s", g_folder);
    logLine(text);
    patch_resident_scripts();   // scripts loaded before this plugin (or before a reload with Insert)
    unsigned round = g_swap_count;
    bool new_waiting = start_new_scripts(true, round);   // ScriptSwap\new\*.bin
    log_state_requesters(WATCHED_STATE);
    log_switch_controllers();
    // the states blocking the switch (C743 bit 1, C1430 bit 4), "on mission", and the console test state
    for (uint32_t state : {0xDB42D8AEu, 0xEB62D6F7u, 0xB0C1A2F1u, 0xC9542EFFu}) {
        log_state_parents(state, 0);
    }
    unsigned reported = 0;
    ULONGLONG next_retry = GetTickCount64() + NEW_SCRIPT_RETRY_MS;
    bool restart_pending = false;
    ULONGLONG mission_seen_at = 0;
    bool cops_set = false;
    bool camila_spawned = false;
    for (;;) {
        if (g_report_count != reported) {
            reported = g_report_count;
            say(g_report);
        }
        if (g_swap_count != round) {   // a mission's mod was swapped in: stop the new scripts now
            round = g_swap_count;
            stop_new_threads();
            restart_pending = true;
            mission_seen_at = 0;
            cops_set = false;
            camila_spawned = false;
            g_camila = Ped();
        }
        if (!camila_spawned && !restart_pending) {
            Entity player = PLAYER::PLAYER_PED_ID();
            if (DECORATOR::DECOR_GET_INT(player, DEATHWISH_STATE_KEY) == DEATHWISH_ESCAPED && player_near_vdpd(player)) {
                spawn_camila_party();
                camila_spawned = true;
            }
        }
        signal_if_camila_died();
        keep_flip_car_away();
        // Only once deathwish runs for this load (its state decor keeps the last run's value until then),
        // and only done once the cops exist.
        if (!cops_set && !restart_pending && deathwish_switched(PLAYER::PLAYER_PED_ID())) {
            int replaced = replace_nearby_peds(PLAYER::PLAYER_PED_ID());
            cops_set = replaced > 0;
            if (cops_set) {
                snprintf(text, sizeof(text), "ScriptSwap: replaced %d peds around the player with free ones set on the player",
                         replaced);
                logLine(text);
            }
        }
        if (restart_pending && script_thread(g_swapped_hash)) {   // ...and start them once it runs
            if (mission_seen_at == 0) {
                mission_seen_at = GetTickCount64();
            }
            if (GetTickCount64() - mission_seen_at >= AFTER_LOAD_MS) {
                restart_pending = false;
                new_waiting = start_new_scripts(true, round);
            }
        }
        leave_vehicle_if_requested();
        if (GetTickCount64() >= next_retry) {
            if (new_waiting) {
                new_waiting = start_new_scripts(false, round);
            }
            log_vehicle_budget();
            log_new_scripts();
            next_retry = GetTickCount64() + NEW_SCRIPT_RETRY_MS;
        }
        WAIT(0);
    }
}

// The ScriptSwap folder beside this .asi.
static void set_folder(HMODULE module) {
    GetModuleFileNameA(module, g_folder, sizeof(g_folder));
    char *slash = strrchr(g_folder, '\\');
    if (slash) {
        slash[1] = '\0';
    }
    strncat(g_folder, "ScriptSwap\\", sizeof(g_folder) - strlen(g_folder) - 1);
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        set_folder(module);
        // Hooked at load, before the game streams its first scripts (the story manager loads early).
        g_hooked = install_hook(g_install_failure, sizeof(g_install_failure));
        scriptRegister(module, scriptMain);
        keyboardHandlerRegister(on_key);
    }
    if (reason == DLL_PROCESS_DETACH) {
        if (g_slot && g_original_place) {
            write_slot(g_original_place);
        }
        keyboardHandlerUnregister(on_key);
        scriptUnregister(module);
    }
    return TRUE;
}
