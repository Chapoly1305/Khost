// Redzone sanitizer, guest side (see common/asan_def.h for the design).
//
// Everything here runs in firmware context, so code lives in .rt_dmz_handler and data in
// .rt_dmz_data, like the other HAL handlers. No libc calls: GCC must not turn the loops into
// memset/memcpy calls into the runtime's protected .text.
#include "rt_global.h"
#include "rt_data.h"
#include "rt_cpu.h"
#include "data_def.h"
#include "asan_def.h"

#define DMZ_CODE __attribute__((target("thumb"))) __attribute__((section(".rt_dmz_handler"))) \
                 __attribute__((optimize("no-tree-loop-distribute-patterns")))

AsanState RUNTIME_asan_state __attribute__((section(".rt_dmz_data")));
uint8_t RUNTIME_asan_shadow[ASAN_SHADOW_MAX + ASAN_SHADOW_SLACK] __attribute__((section(".rt_dmz_data"), aligned(4)));

void HAL_crash();
void RUNTIME_asan_wdt_feed(uint32_t addr, uint32_t value);

#define S (RUNTIME_asan_state)

static inline __attribute__((always_inline)) uint32_t rd32(uint32_t a) { return *(volatile uint32_t *)a; }

DMZ_CODE static int in_ram(uint32_t a) {
    return (a - S.ram_base) < S.ram_size;
}

DMZ_CODE static void shadow_set(uint32_t start, uint32_t len, uint8_t kind) {
    uint32_t lo = start < S.ram_base ? S.ram_base : start;
    uint64_t hi64 = (uint64_t)start + len;
    uint64_t end64 = (uint64_t)S.ram_base + S.ram_size;
    uint32_t hi = (uint32_t)(hi64 < end64 ? hi64 : end64);
    volatile uint8_t *p = RUNTIME_asan_shadow;
    for (uint32_t a = lo; a < hi; a++) {
        p[a - S.ram_base] = kind;
    }
    if (kind && lo < hi) {
        if (lo - S.ram_base < S.dirty_lo) S.dirty_lo = lo - S.ram_base;
        if (hi - S.ram_base > S.dirty_hi) S.dirty_hi = hi - S.ram_base;
    }
}

// ---- allocation tracking (wiki EMU-3074) ----------------------------------------------------
// blocks[] holds every allocation of this execution (seq = index + 1); live[] is the sorted list
// of live allocations (by start), searched by bisection, in the manner of LibAFL
// crates/libafl_asan/src/tracking/guest.rs (MIT).

/// index into live[] of the first entry whose block starts at or after a
DMZ_CODE static uint32_t live_lower(uint32_t a) {
    uint32_t lo = 0, hi = S.n_live;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (S.blocks[S.live[mid]].start < a) lo = mid + 1; else hi = mid;
    }
    return lo;
}

/// blocks[] index of the live block starting exactly at p, or -1
DMZ_CODE static int live_find(uint32_t p) {
    uint32_t i = live_lower(p);
    if (i < S.n_live && S.blocks[S.live[i]].start == p) {
        return (int)S.live[i];
    }
    return -1;
}

/// blocks[] index of the live block containing a, or -1
DMZ_CODE static int live_containing(uint32_t a) {
    uint32_t i = live_lower(a + 1);         // first block starting after a
    if (i == 0) {
        return -1;
    }
    AsanBlock *b = &S.blocks[S.live[i - 1]];
    return a >= b->start && a < b->end ? (int)S.live[i - 1] : -1;
}

DMZ_CODE static void live_remove(uint32_t p) {
    uint32_t i = live_lower(p);
    if (i < S.n_live && S.blocks[S.live[i]].start == p) {
        for (; i + 1 < S.n_live; i++) S.live[i] = S.live[i + 1];
        S.n_live--;
    }
}

/// new allocation record; returns its index or -1 when the tables are full
DMZ_CODE static int track_alloc(uint32_t p, uint32_t end, uint32_t req, uint32_t lr) {
    S.n_alloc++;
    live_remove(p);                         // a block handed out twice replaces the old record
    if (S.n_blocks >= ASAN_MAX_BLOCKS || S.n_live >= ASAN_MAX_REQ) {
        S.live_overflow = 1;
        return -1;
    }
    int idx = (int)S.n_blocks++;
    AsanBlock *b = &S.blocks[idx];
    b->start = p;
    b->end = end < p ? p : end;
    b->req = req;
    b->seq = S.n_alloc;
    b->lr = lr & ~1u;
    b->free_seq = 0;
    b->free_lr = 0;
    b->bsize = 0;
    uint32_t i = live_lower(p);
    for (uint32_t j = S.n_live; j > i; j--) S.live[j] = S.live[j - 1];
    S.live[i] = (uint32_t)idx;
    S.n_live++;
    return idx;
}

/// most recent freed record containing a (start == a if exact), or -1
DMZ_CODE static int freed_containing(uint32_t a, int exact) {
    for (int i = (int)S.n_blocks - 1; i >= 0; i--) {
        AsanBlock *b = &S.blocks[i];
        if (!b->free_seq) continue;
        if (exact ? b->start == a : (a >= b->start && (a < b->end || (a == b->start)))) {
            return i;
        }
    }
    return -1;
}

/// nearest block of an address: the live block containing it, else the most recent freed block
/// containing it, else the closest allocated-or-freed block (below wins a tie)
DMZ_CODE static int nearest_block(uint32_t a) {
    int i = live_containing(a);
    if (i >= 0) return i;
    i = freed_containing(a, 0);
    if (i >= 0) return i;
    int best = -1;
    uint32_t best_d = 0xffffffffu;
    int best_below = 0;
    for (int k = (int)S.n_blocks - 1; k >= 0; k--) {
        AsanBlock *b = &S.blocks[k];
        int below = b->end <= a;
        uint32_t d = below ? a - b->end : b->start - a;
        int live = b->free_seq == 0;
        int better = best < 0 || d < best_d || (d == best_d && below && !best_below)
                     || (d == best_d && below == best_below && live && S.blocks[best].free_seq);
        if (better) {
            best = k;
            best_d = d;
            best_below = below;
        }
    }
    return best;
}

/// snapshot the block of the first hard report
DMZ_CODE static void capture_block(int idx) {
    S.first_has_block = idx >= 0;
    if (idx >= 0) {
        // word copy (a struct assignment may become a memcpy call into the protected runtime)
        volatile uint32_t *d = (volatile uint32_t *)&S.first_block;
        volatile uint32_t *src = (volatile uint32_t *)&S.blocks[idx];
        for (uint32_t i = 0; i < sizeof(AsanBlock) / 4; i++) d[i] = src[i];
    }
}

/// range scan of the first hard multi-byte access: every byte, regions in address order
DMZ_CODE static void capture_range(uint32_t start, uint32_t len) {
    if (len > S.ram_size) {
        len = S.ram_size;               // callers pass non-wild ranges; keep the scan bounded
    }
    S.first_range = 1;
    S.first_range_start = start;
    S.first_range_len = len;
    S.first_range_poisoned = 0;
    S.first_n_segs = 0;
    volatile uint8_t *sh = RUNTIME_asan_shadow;
    int home = in_ram(start) ? live_containing(start) : -1;
    int cached = -1;
    uint32_t cur_kind = 0xffffffffu, cur_seq = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint32_t b = start + i;
        uint32_t k = 0, seq = 0;
        if (in_ram(b)) {
            k = sh[b - S.ram_base];
            if (k) {
                S.first_range_poisoned++;
                if (k == ASAN_K_QUARANTINE) {
                    int f = freed_containing(b, 0);
                    if (f >= 0) seq = S.blocks[f].seq;
                }
            } else {
                if (cached < 0 || b < S.blocks[cached].start || b >= S.blocks[cached].end) {
                    cached = live_containing(b);
                }
                if (cached >= 0 && cached != home) seq = S.blocks[cached].seq;
            }
        }
        if (k == cur_kind && seq == cur_seq) {
            if (S.first_n_segs <= ASAN_MAX_SEGS) S.first_segs[S.first_n_segs - 1].len++;
            continue;
        }
        cur_kind = k;
        cur_seq = seq;
        if (S.first_n_segs < ASAN_MAX_SEGS) {
            S.first_segs[S.first_n_segs].len = 1;
            S.first_segs[S.first_n_segs].kind = k;
            S.first_segs[S.first_n_segs].seq = seq;
        }
        S.first_n_segs++;
    }
}

/// record a report. addr = first bad byte; [rstart, rstart + size) = the whole access;
/// extra = mem* length (0 otherwise); blk = block for the detail lines (-2 = nearest of addr)
DMZ_CODE static void report_ex(uint32_t write, uint32_t addr, uint32_t size, uint32_t pc,
                               uint32_t kind, uint32_t extra, uint32_t rstart, int blk) {
    if (S.in_alloc) {
        return;
    }
    for (uint32_t i = 0; i < S.n_ignore && i < ASAN_MAX_IGNORE; i++) {
        if (S.ignore[i] == pc) {
            return;
        }
    }
    int soft = kind == ASAN_K_SOFT && !S.soft_crash;
    if (soft) {
        S.soft++;
    } else {
        if (S.hard == 0) {
            S.first_pc = pc;
            S.first_addr = addr;
            S.first_size = size;
            S.first_kind = kind;
            S.first_write = write;
            S.first_extra = extra;
            if (kind != ASAN_K_CORRUPT) {
                capture_block(blk == -2 ? nearest_block(addr) : blk);
                if (kind >= ASAN_K_SOFT && (extra || size > 4)) {
                    capture_range(rstart, extra ? extra : size);
                }
            }
        }
        S.hard++;
    }
    // new (site, kind) in this run: coverage feedback, like the SAFIREFUZZ side
    uint32_t key = (pc ^ (kind << 24) ^ (write << 31)) * 0x9E3779B1u;
    uint32_t slot = (key >> 26) & 63;
    for (uint32_t probe = 0; probe < 64; probe++) {
        uint32_t s = (slot + probe) & 63;
        if (S.seen[s] == key) {
            break;
        }
        if (S.seen[s] == 0) {
            S.seen[s] = key;
            if (S.n_sites < ASAN_MAX_SITES) {
                AsanSite *e = &S.sites[S.n_sites];
                e->pc = pc;
                e->addr = addr;
                e->size = size;
                e->kind = kind;
                e->write = write;
            }
            S.n_sites++;
            if (!S.nocov) {
                RUNTIME_firmware_state.coverage_map[(key >> 7) & (COVERAGE_MAP_SIZE - 1)]++;
            }
            break;
        }
    }
    if (S.halt && !soft) {
        HAL_crash();
    }
}

/// offset of the byte to report in [addr, addr + n) clipped to RAM: the first byte of a hard kind,
/// else the first soft byte; 0xffffffff when the whole range is addressable. A soft byte no
/// longer hides a hard byte later in the same access (wiki EMU-3508). n must be <= ram_size.
DMZ_CODE static uint32_t first_bad(uint32_t addr, uint32_t n) {
    uint64_t lo = addr < S.ram_base ? S.ram_base : addr;
    uint64_t hi = (uint64_t)addr + n;
    uint64_t ram_end = (uint64_t)S.ram_base + S.ram_size;
    if (hi > ram_end) hi = ram_end;
    volatile uint8_t *sh = RUNTIME_asan_shadow;
    uint32_t soft = 0xffffffffu;
    for (uint64_t b = lo; b < hi; b++) {
        uint8_t k = sh[b - S.ram_base];
        if (k == 0) {
            continue;
        }
        if (k != ASAN_K_SOFT) {
            return (uint32_t)(b - addr);
        }
        if (soft == 0xffffffffu) {
            soft = (uint32_t)(b - addr);
        }
    }
    return soft;
}

/// slow path of RUNTIME_asan_check (rt_asan_asm.S): every byte of the access
DMZ_CODE void asan_slow(uint32_t addr, uint32_t site) {
    uint32_t size = site & 0xff;
    uint32_t write = (site >> 8) & 1;
    uint32_t pc = site >> 9;
    uint32_t bad = first_bad(addr, size);
    if (bad != 0xffffffffu) {
        report_ex(write, addr + bad, size, pc, RUNTIME_asan_shadow[addr + bad - S.ram_base], 0,
                  addr, -2);
    }
}

/// store check for stores the runtime emulates (STREX{,B,H}, wiki EMU-3071): same check and
/// report as an inline check stub at the instruction
DMZ_CODE void RUNTIME_asan_store(uint32_t addr, uint32_t size, uint32_t pc) {
    if (S.enabled) {
        asan_slow(addr, ASAN_SITE(pc, 1, size));
    }
}

DMZ_CODE static void check_range(uint32_t write, uint32_t addr, uint32_t n, uint32_t pc) {
    if (n == 0 || S.in_alloc) {
        return;
    }
    // a length larger than RAM, or a range that starts in RAM and runs past its end, cannot be
    // a valid object: report it as wild-length instead of scanning up to 4 GiB byte by byte
    // (which turned a length-underflow crash into a timeout)
    if (n > S.ram_size || (in_ram(addr) && (uint64_t)addr + n > (uint64_t)S.ram_base + S.ram_size)) {
        report_ex(write, addr, n, pc, ASAN_K_WILD, n, addr, -2);
        return;
    }
    uint32_t bad = first_bad(addr, n);
    if (bad != 0xffffffffu) {
        report_ex(write, addr + bad, n, pc, RUNTIME_asan_shadow[addr + bad - S.ram_base], n, addr,
                  -2);
    }
}


DMZ_CODE static void report(uint32_t write, uint32_t addr, uint32_t size, uint32_t pc,
                            uint32_t kind, uint32_t extra) {
    report_ex(write, addr, size, pc, kind, extra, addr, -2);
}

// ---- pool allocator ------------------------------------------------------------------------

DMZ_CODE static void pool_add(uint32_t pool) {
    for (uint32_t i = 0; i < S.n_pools; i++) {
        if (S.pools[i] == pool) {
            return;
        }
    }
    if (S.n_pools < ASAN_MAX_POOLS) {
        S.pools[S.n_pools++] = pool;
    }
}

DMZ_CODE static void corrupt(uint32_t pool, uint32_t link) {
    uint32_t saved = S.in_alloc;
    S.in_alloc = 0;
    report(1, link, 4, link, ASAN_K_CORRUPT, pool);
    S.in_alloc = saved;
}

/// rebuild the pool's shadow from its free/alloc lists and check them (EVAL-PLAN §4.1)
DMZ_CODE static void resync(uint32_t pool) {
    uint32_t size = rd32(pool + S.pool_size_off);
    uint32_t end = pool + size;
    if (!in_ram(pool) || size < S.pool_ctrl_size || !in_ram(end - 1)) {
        corrupt(pool, pool + S.pool_size_off);
        return;
    }
    shadow_set(pool, size, ASAN_K_FREE);
    shadow_set(pool, S.pool_ctrl_size, ASAN_K_HEADER);
    for (int list = 0; list < 2; list++) {
        uint32_t link = pool + (list ? S.pool_alloc_head_off : S.pool_free_head_off);
        uint32_t p = rd32(link);
        uint32_t n = 0;
        while (p) {
            uint32_t bsz = 0;
            if ((p & 3) == 0 && p >= pool + S.pool_ctrl_size && p + 8 < end) {
                bsz = rd32(p);
            }
            if (bsz < 8 || (bsz & 3) || (uint64_t)p + bsz > end || n > 4096) {
                corrupt(pool, link);
                break;
            }
            shadow_set(p, 8, ASAN_K_HEADER);
            if (list) {
                uint32_t user = bsz - 8;
                int li = live_find(p + 8);
                uint32_t req = li >= 0 && S.blocks[li].req < user ? S.blocks[li].req : user;
                shadow_set(p + 8, req, 0);
                shadow_set(p + 8 + req, user - req, ASAN_K_TAIL);
            }
            link = p + 4;
            p = rd32(link);
            n++;
        }
    }
}

// call hooks (from rewritten windows: r0-r2 = firmware r0-r2, r3 = firmware lr)
DMZ_CODE void RUNTIME_asan_alloc_entry(uint32_t pool, uint32_t n, uint32_t r2, uint32_t lr) {
    (void)r2;
    S.in_alloc++;
    S.pending_pool = pool;
    S.pending_req = n;
    S.pending_lr = lr;
}

DMZ_CODE void RUNTIME_asan_alloc_exit(uint32_t ret) {
    if (S.in_alloc) {
        S.in_alloc--;
    }
    if (!S.pending_pool) {
        return;
    }
    pool_add(S.pending_pool);
    if (ret) {
        // usable block = the pool block behind its 8-byte header
        uint32_t end = ret + S.pending_req;
        if (in_ram(ret - 8) && (ret & 3) == 0) {
            uint32_t bsz = rd32(ret - 8);
            if (bsz >= 8 && (uint64_t)ret + bsz - 8 <= (uint64_t)S.ram_base + S.ram_size) {
                end = ret + bsz - 8;
            }
        }
        track_alloc(ret, end, S.pending_req, S.pending_lr);
    }
    resync(S.pending_pool);
}

/// free check (wiki EMU-3075): a live block is marked freed and 1 returned; free(NULL) returns
/// 0; anything else is a hard double-free (pointer = start of a freed block) or invalid-free
/// report (pc = caller LR) and returns 0
DMZ_CODE static int free_check(uint32_t p, uint32_t lr) {
    if (!p) {
        return 0;
    }
    int idx = live_find(p);
    if (idx >= 0) {
        S.blocks[idx].free_seq = ++S.n_free;
        S.blocks[idx].free_lr = lr & ~1u;
        live_remove(p);
        return 1;
    }
    int f = freed_containing(p, 1);
    if (f >= 0) {
        report_ex(1, p, 0, lr & ~1u, ASAN_K_DOUBLE_FREE, 0, p, f);
    } else if (!S.live_overflow) {
        // region of the pointer: shadow kind (size field), or the live block it points into
        uint32_t k = in_ram(p) ? RUNTIME_asan_shadow[p - S.ram_base] : 0;
        int c = k ? -1 : live_containing(p);
        if (S.hard == 0) {
            S.first_region_seq = c >= 0 ? S.blocks[c].seq : 0;
        }
        report_ex(1, p, k, lr & ~1u, ASAN_K_INVALID_FREE, 0, p, -2);
    }
    return 0;
}

DMZ_CODE void RUNTIME_asan_free_entry(uint32_t pool, uint32_t p, uint32_t r2, uint32_t lr) {
    (void)r2;
    free_check(p, lr);
    S.in_alloc++;
    S.pending_pool = pool;
}

DMZ_CODE void RUNTIME_asan_free_exit() {
    if (S.in_alloc) {
        S.in_alloc--;
    }
    if (!S.pending_pool) {
        return;
    }
    pool_add(S.pending_pool);
    resync(S.pending_pool);
}

// ---- replace mode (NN_ASAN_ALLOC=replace, wiki EMU-3076) ---------------------------------------
// The alloc/free entry hooks return straight to the caller (asan_block.cpp emits the return);
// the firmware allocator never runs. Requests are served from the pool's own region
// [pool + ctrl_size, pool + size) by a first-fit backend with coalescing. The frontend is a hand
// translation into C of LibAFL crates/libafl_asan/src/allocator/frontend/default.rs (MIT):
// metadata out of band, red_zone_size bytes on both sides (allocated = 2 * rz + align_up(len),
// 8-byte alignment), freed blocks poisoned and kept in a FIFO quarantine of quarantine_size
// bytes, purged oldest first (purge_quarantine).

DMZ_CODE static uint32_t align8(uint32_t v) {
    return (v + 7) & ~7u;
}

DMZ_CODE static int chunk_insert(uint32_t at, uint32_t start, uint32_t len, uint32_t free, uint32_t arena) {
    if (S.n_chunks >= ASAN_MAX_CHUNKS) {
        return 0;
    }
    for (uint32_t j = S.n_chunks; j > at; j--) {
        volatile uint32_t *d = (volatile uint32_t *)&S.chunks[j];
        volatile uint32_t *src = (volatile uint32_t *)&S.chunks[j - 1];
        for (uint32_t w = 0; w < sizeof(AsanChunk) / 4; w++) d[w] = src[w];
    }
    S.chunks[at].start = start;
    S.chunks[at].len = len;
    S.chunks[at].free = free;
    S.chunks[at].arena = arena;
    S.n_chunks++;
    return 1;
}

DMZ_CODE static void chunk_delete(uint32_t at) {
    for (uint32_t j = at; j + 1 < S.n_chunks; j++) {
        volatile uint32_t *d = (volatile uint32_t *)&S.chunks[j];
        volatile uint32_t *src = (volatile uint32_t *)&S.chunks[j + 1];
        for (uint32_t w = 0; w < sizeof(AsanChunk) / 4; w++) d[w] = src[w];
    }
    S.n_chunks--;
}

/// arena of a pool, created on first use from the pool control block (base = pool, size at
/// pool + size_off); -1 if the pool is not valid
DMZ_CODE static int arena_get(uint32_t pool) {
    for (uint32_t i = 0; i < S.n_arenas; i++) {
        if (S.arenas[i].pool == pool) return (int)i;
    }
    if (S.n_arenas >= ASAN_MAX_POOLS || !in_ram(pool)) {
        return -1;
    }
    uint32_t size = rd32(pool + S.pool_size_off);
    if (size < S.pool_ctrl_size + 8 || !in_ram(pool + size - 1)) {
        return -1;
    }
    uint32_t start = align8(pool + S.pool_ctrl_size), end = (pool + size) & ~7u;
    if (end <= start) {
        return -1;
    }
    uint32_t a = S.n_arenas;
    uint32_t at = 0;
    while (at < S.n_chunks && S.chunks[at].start < start) at++;
    if (!chunk_insert(at, start, end - start, 1, a)) {
        return -1;
    }
    S.arenas[a].pool = pool;
    S.arenas[a].start = start;
    S.arenas[a].end = end;
    S.n_arenas++;
    shadow_set(pool, size, ASAN_K_FREE);
    shadow_set(pool, S.pool_ctrl_size, ASAN_K_HEADER);
    return (int)a;
}

/// backend: first fit in the arena, split; 0 if no chunk is large enough
DMZ_CODE static uint32_t backend_alloc(uint32_t arena, uint32_t len) {
    for (uint32_t i = 0; i < S.n_chunks; i++) {
        AsanChunk *c = &S.chunks[i];
        if (c->arena != arena || !c->free || c->len < len) continue;
        if (c->len > len && chunk_insert(i + 1, c->start + len, c->len - len, 1, arena)) {
            c = &S.chunks[i];
            c->len = len;
        }
        c->free = 0;
        return c->start;
    }
    return 0;
}

/// backend: free the chunk at start, coalesce with free neighbours of the same arena
DMZ_CODE static void backend_free(uint32_t start) {
    uint32_t i = 0;
    while (i < S.n_chunks && S.chunks[i].start != start) i++;
    if (i == S.n_chunks) return;
    S.chunks[i].free = 1;
    if (i + 1 < S.n_chunks && S.chunks[i + 1].free && S.chunks[i + 1].arena == S.chunks[i].arena
        && S.chunks[i].start + S.chunks[i].len == S.chunks[i + 1].start) {
        S.chunks[i].len += S.chunks[i + 1].len;
        chunk_delete(i + 1);
    }
    if (i > 0 && S.chunks[i - 1].free && S.chunks[i - 1].arena == S.chunks[i].arena
        && S.chunks[i - 1].start + S.chunks[i - 1].len == S.chunks[i].start) {
        S.chunks[i - 1].len += S.chunks[i].len;
        chunk_delete(i);
    }
}

DMZ_CODE static void purge_quarantine() {
    while (S.quarantine_used > S.quarantine_size && S.q_count) {
        AsanBlock *b = &S.blocks[S.q[S.q_head]];
        S.q_head = (S.q_head + 1) % ASAN_MAX_BLOCKS;
        S.q_count--;
        uint32_t orig = b->start - S.redzone;
        backend_free(orig);
        shadow_set(orig, b->bsize, ASAN_K_FREE);
        S.quarantine_used -= b->bsize;
    }
}

/// alloc(pool, n) in replace mode; r0 of the return. The size arithmetic of the firmware's pool
/// allocator is kept (n = 0 -> NULL; n rounded up to 4 with 32-bit wrap-around, so a request
/// such as 0xfffffffe gets a 0-byte block, as on the device): block length = min(n, usable)
DMZ_CODE uint32_t RUNTIME_asan_replace_alloc(uint32_t pool, uint32_t n, uint32_t r2, uint32_t lr) {
    (void)r2;
    if (n == 0) {
        return 0;
    }
    uint32_t r4 = (n & 3) ? ((n + 3) & ~3u) : n;
    uint32_t tot = r4 + 8;
    if (tot < 8) tot = 8;
    uint32_t len = n < tot - 8 ? n : tot - 8;
    int a = arena_get(pool);
    if (a < 0 || len > S.ram_size) {
        return 0;
    }
    uint32_t rz = S.redzone;
    uint32_t alen = align8(len);
    uint32_t bsize = 2 * rz + alen;
    if (bsize == 0) bsize = 8;
    uint32_t orig = backend_alloc((uint32_t)a, bsize);
    if (!orig) {
        return 0;
    }
    uint32_t data = orig + rz;
    int idx = track_alloc(data, data + len, n, lr);
    if (idx >= 0) {
        S.blocks[idx].bsize = bsize;
    }
    shadow_set(orig, rz, ASAN_K_REDZONE);
    shadow_set(data, len, 0);
    shadow_set(data + len, bsize - rz - len, ASAN_K_REDZONE);
    return data;
}

/// free(pool, p) in replace mode: free checks as in pool mode; a live block goes to the
/// quarantine (poisoned with the quarantine kind), then the quarantine is purged
DMZ_CODE uint32_t RUNTIME_asan_replace_free(uint32_t pool, uint32_t p, uint32_t r2, uint32_t lr) {
    (void)pool;
    (void)r2;
    int idx = p ? live_find(p) : -1;
    if (!free_check(p, lr) || idx < 0) {
        return 0;
    }
    AsanBlock *b = &S.blocks[idx];
    shadow_set(b->start - S.redzone, b->bsize, ASAN_K_QUARANTINE);
    S.q[(S.q_head + S.q_count) % ASAN_MAX_BLOCKS] = (uint32_t)idx;
    S.q_count++;
    S.quarantine_used += b->bsize;
    purge_quarantine();
    return 0;
}

DMZ_CODE void RUNTIME_asan_memcpy(uint32_t dst, uint32_t src, uint32_t n, uint32_t lr) {
    uint32_t pc = (lr & ~1u) - 4;
    // destination first: since EMU-3508 a source range that crosses from a soft into a hard
    // redzone is a hard read; checking dst first keeps a hard write as the first report
    check_range(1, dst, n, pc);
    check_range(0, src, n, pc);
}

DMZ_CODE void RUNTIME_asan_memset(uint32_t dst, uint32_t v, uint32_t n, uint32_t lr) {
    (void)v;
    check_range(1, dst, n, (lr & ~1u) - 4);
}

/// watchdog deadline from the last reload (wiki EMU-3077). Called with (0, 0) at reset and from
/// the MMIO write emulation (rt_emu.c) for every peripheral store
DMZ_CODE void RUNTIME_asan_wdt_feed(uint32_t addr, uint32_t value) {
    if (!S.enabled || !S.wdt_limit) {
        return;
    }
    if (addr) {
        if (addr - ASAN_WDT_RR0 >= 0x20 || value != ASAN_WDT_RELOAD) {
            return;
        }
        S.wdt_mark = RUNTIME_firmware_state.block_count;
    }
    uint32_t lim = S.wdt_mark + S.wdt_limit + 1;
    if (lim < S.wdt_mark || lim > MAX_BLOCK) {
        lim = MAX_BLOCK;
    }
    RUNTIME_firmware_state.block_limit = lim;
}

// ---- HAL hooks for harness trampolines -------------------------------------------------------

/// per-execution reset: call after the harness zeroed RAM and before the target runs
DMZ_CODE void HAL_asan_reset() {
    if (!S.enabled) {
        return;
    }
    // clear only what was poisoned since the last reset (the shadow outside it stays 0);
    // word stores where aligned
    volatile uint8_t *sh = RUNTIME_asan_shadow;
    uint32_t lo = S.dirty_lo, hi = S.dirty_hi;
    if (hi > ASAN_SHADOW_MAX) hi = ASAN_SHADOW_MAX;
    uint32_t i = lo;
    for (; i < hi && (i & 3); i++) sh[i] = 0;
    for (; i + 4 <= hi; i += 4) *(volatile uint32_t *)&sh[i] = 0;
    for (; i < hi; i++) sh[i] = 0;
    S.dirty_lo = 0xffffffffu;
    S.dirty_hi = 0;
    for (uint32_t i = 0; i < S.n_regions && i < ASAN_MAX_REGIONS; i++) {
        shadow_set(S.regions[i].start, S.regions[i].len, (uint8_t)S.regions[i].kind);
    }
    S.hard = S.soft = S.n_sites = 0;
    S.first_pc = S.first_addr = S.first_size = S.first_kind = S.first_write = S.first_extra = 0;
    S.in_alloc = S.pending_pool = S.pending_req = S.pending_lr = 0;
    S.n_pools = 0;
    S.n_alloc = S.n_free = S.n_blocks = S.n_live = S.live_overflow = 0;
    S.first_has_block = S.first_range = S.first_n_segs = S.first_region_seq = 0;
    S.n_arenas = S.n_chunks = S.quarantine_used = S.q_head = S.q_count = 0;
    // watchdog oracle: count from run start; the coverage stub's block budget becomes the
    // watchdog deadline (bkpt #8 when reached; the host tells it apart from MAX_BLOCK)
    S.wdt_mark = 0;
    S.wdt_fired = 0;
    if (S.wdt_limit) {
        RUNTIME_asan_wdt_feed(0, 0);
    }
    for (int i = 0; i < 64; i++) {
        S.seen[i] = 0;
    }
}

/// poison(addr, len, kind) from a harness trampoline (e.g. RX bytes past the declared length)
DMZ_CODE void HAL_asan_poison(uint32_t addr, uint32_t len, uint32_t kind) {
    if (S.enabled) {
        shadow_set(addr, len, (uint8_t)kind);
    }
}

/// end of the target call: final pool check, then crash if a hard violation was seen
DMZ_CODE void HAL_asan_exit() {
    if (!S.enabled) {
        return;
    }
    for (uint32_t i = 0; i < S.n_pools; i++) {
        resync(S.pools[i]);
    }
    if (S.hard) {
        HAL_crash();
    }
}
