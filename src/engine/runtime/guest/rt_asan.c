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

DMZ_CODE static void report(uint32_t write, uint32_t addr, uint32_t size, uint32_t pc,
                            uint32_t kind, uint32_t extra) {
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

/// slow path of RUNTIME_asan_check (rt_asan_asm.S): every byte of the access
DMZ_CODE void asan_slow(uint32_t addr, uint32_t site) {
    uint32_t size = site & 0xff;
    uint32_t write = (site >> 8) & 1;
    uint32_t pc = site >> 9;
    volatile uint8_t *sh = RUNTIME_asan_shadow;
    for (uint32_t i = 0; i < size; i++) {
        uint32_t b = addr + i;
        if (!in_ram(b)) {
            continue;
        }
        uint8_t k = sh[b - S.ram_base];
        if (k) {
            report(write, b, size, pc, k, 0);
            return;
        }
    }
}

DMZ_CODE static void check_range(uint32_t write, uint32_t addr, uint32_t n, uint32_t pc) {
    if (n == 0 || S.in_alloc) {
        return;
    }
    volatile uint8_t *sh = RUNTIME_asan_shadow;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t b = addr + i;
        if (!in_ram(b)) {
            continue;
        }
        uint8_t k = sh[b - S.ram_base];
        if (k) {
            report(write, b, n, pc, k, n);
            return;
        }
    }
}

// ---- pool allocator ------------------------------------------------------------------------

DMZ_CODE static uint32_t req_get(uint32_t p, uint32_t dflt) {
    for (uint32_t i = 0; i < S.n_req; i++) {
        if (S.req[i].ptr == p) {
            return S.req[i].n < dflt ? S.req[i].n : dflt;
        }
    }
    return dflt;
}

DMZ_CODE static void req_put(uint32_t p, uint32_t n) {
    for (uint32_t i = 0; i < S.n_req; i++) {
        if (S.req[i].ptr == p) {
            S.req[i].n = n;
            return;
        }
    }
    if (S.n_req < ASAN_MAX_REQ) {
        S.req[S.n_req].ptr = p;
        S.req[S.n_req].n = n;
        S.n_req++;
    }
}

DMZ_CODE static void req_del(uint32_t p) {
    for (uint32_t i = 0; i < S.n_req; i++) {
        if (S.req[i].ptr == p) {
            S.req[i] = S.req[S.n_req - 1];
            S.n_req--;
            return;
        }
    }
}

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
                uint32_t req = req_get(p + 8, user);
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
DMZ_CODE void RUNTIME_asan_alloc_entry(uint32_t pool, uint32_t n) {
    S.in_alloc++;
    S.pending_pool = pool;
    S.pending_req = n;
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
        req_put(ret, S.pending_req);
    }
    resync(S.pending_pool);
}

DMZ_CODE void RUNTIME_asan_free_entry(uint32_t pool, uint32_t p) {
    S.in_alloc++;
    S.pending_pool = pool;
    req_del(p);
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

DMZ_CODE void RUNTIME_asan_memcpy(uint32_t dst, uint32_t src, uint32_t n, uint32_t lr) {
    uint32_t pc = (lr & ~1u) - 4;
    check_range(0, src, n, pc);
    check_range(1, dst, n, pc);
}

DMZ_CODE void RUNTIME_asan_memset(uint32_t dst, uint32_t v, uint32_t n, uint32_t lr) {
    (void)v;
    check_range(1, dst, n, (lr & ~1u) - 4);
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
    S.in_alloc = S.pending_pool = S.pending_req = 0;
    S.n_pools = S.n_req = 0;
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
