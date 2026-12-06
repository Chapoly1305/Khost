#ifndef ASAN_DEF_H
#define ASAN_DEF_H

// Redzone sanitizer state shared by the host engine and the guest runtime.
// Design and semantics are the same as the SAFIREFUZZ fork's `src/asan.rs` (branch `redzone`):
// 1:1 byte shadow over MCU RAM, inline checks in front of loads/stores, heap redzones rebuilt
// from the firmware's own pool allocator after every alloc/free (Frankenstein method),
// memcpy/memset interceptors, halt_on_error=0 by default.

#include "stdint.h"

// shadow covers at most this much RAM (+ slack for the last-byte check)
#define ASAN_SHADOW_MAX         0x10000
#define ASAN_SHADOW_SLACK       16

// shadow kinds (0 = addressable)
#define ASAN_K_SOFT             0xf8    // reported, coverage feedback, not a crash
#define ASAN_K_REDZONE          0xf9    // harness-declared hard redzone
#define ASAN_K_HEADER           0xfa    // pool control block and block headers
#define ASAN_K_FREE             0xfb    // free pool memory
#define ASAN_K_TAIL             0xfc    // allocated block past the requested size
#define ASAN_K_CORRUPT          0xfd    // report kind only: pool list corruption
#define ASAN_K_QUARANTINE       0xfe    // replace mode: freed block in the quarantine (EMU-3076)
#define ASAN_K_DOUBLE_FREE      0xf0    // report kind only: free of a freed block (EMU-3075)
#define ASAN_K_INVALID_FREE     0xf1    // report kind only: free of a non-block pointer (EMU-3075)
#define ASAN_K_WDT              0xf2    // report kind only: watchdog starvation (EMU-3077)

// nRF52 WDT reload: writing ASAN_WDT_RELOAD to WDT->RR[n] (0x40010600 + 4n, n = 0..7) feeds it
#define ASAN_WDT_RR0            0x40010600
#define ASAN_WDT_RELOAD         0x6E524635
#define ASAN_K_WILD             0xf4    // report kind only: mem* length larger than RAM or running
                                        // past the RAM end from inside RAM (EMU-3508)

#define ASAN_MAX_REGIONS        16
#define ASAN_MAX_POOLS          8
#define ASAN_MAX_REQ            256     // live allocations tracked at once
#define ASAN_MAX_IGNORE         16

// packed site argument of the check routine: (orig_pc << 9) | (write << 8) | size
#define ASAN_SITE(pc, write, size) (((pc) << 9) | ((write) ? 0x100 : 0) | ((size) & 0xff))

typedef struct AsanRegion {
    uint32_t start;
    uint32_t len;
    uint32_t kind;
} __attribute__((packed, aligned(4))) AsanRegion;

#define ASAN_MAX_SITES          16
#define ASAN_MAX_BLOCKS         1024    // allocation records per execution (seq = index + 1)
#define ASAN_MAX_SEGS           16      // regions listed on a `range:` line
#define ASAN_MAX_CHUNKS         1024    // replace mode: backend chunks over all arenas

// per-execution allocation record (wiki EMU-3074). [start, end) is the usable block, req the
// requested size; seq counts allocations from 1; free_seq = 0 while the block is live. Caller
// addresses are the guest LR at the hook with the Thumb bit cleared (host maps relocated code).
typedef struct AsanBlock {
    uint32_t start;
    uint32_t end;
    uint32_t req;
    uint32_t seq;
    uint32_t lr;
    uint32_t free_seq;
    uint32_t free_lr;
    uint32_t bsize;             // replace mode: backend size incl. redzones (start - redzone)
} __attribute__((packed, aligned(4))) AsanBlock;

// one region of a multi-byte access: shadow kind (0 = addressable), seq of the live block
// (kind 0, another block than the one the range starts in) or 0
typedef struct AsanSeg {
    uint32_t len;
    uint32_t kind;
    uint32_t seq;
} __attribute__((packed, aligned(4))) AsanSeg;

typedef struct AsanSite {
    uint32_t pc;
    uint32_t addr;
    uint32_t size;
    uint32_t kind;
    uint32_t write;
} __attribute__((packed, aligned(4))) AsanSite;

// replace mode backend chunk (address-sorted, adjacent free chunks coalesced)
typedef struct AsanChunk {
    uint32_t start;
    uint32_t len;
    uint32_t free;
    uint32_t arena;
} __attribute__((packed, aligned(4))) AsanChunk;

typedef struct AsanArena {
    uint32_t pool;
    uint32_t start;
    uint32_t end;
} __attribute__((packed, aligned(4))) AsanArena;

typedef struct AsanState {
    // ---- configuration (written by the host before every run) -- offsets used by asm
    uint32_t enabled;           // 0x00
    uint32_t halt;              // 0x04
    uint32_t soft_crash;        // 0x08
    uint32_t ram_base;          // 0x0c
    uint32_t ram_size;          // 0x10
    // pool allocator family ("nrf_mem"-style; offsets into the control block at the pool base)
    uint32_t pool_size_off;
    uint32_t pool_free_head_off;
    uint32_t pool_alloc_head_off;
    uint32_t pool_ctrl_size;
    uint32_t n_regions;
    AsanRegion regions[ASAN_MAX_REGIONS];
    uint32_t n_ignore;
    uint32_t ignore[ASAN_MAX_IGNORE];
    uint32_t nocov;             // no coverage feedback for report sites (NN_ASAN_NOCOV=1)
    // ---- results (read by the host after the run)
    uint32_t hard;
    uint32_t soft;
    uint32_t first_pc;
    uint32_t first_addr;
    uint32_t first_size;
    uint32_t first_kind;
    uint32_t first_write;
    uint32_t first_extra;       // memcpy/memset length, or pool for pool-corrupt
    uint32_t n_sites;           // distinct (pc, kind, write) this run
    AsanSite sites[ASAN_MAX_SITES];     // the first ASAN_MAX_SITES of them
    // ---- runtime bookkeeping
    uint32_t in_alloc;
    uint32_t pending_pool;
    uint32_t pending_req;
    uint32_t n_pools;
    uint32_t pools[ASAN_MAX_POOLS];
    uint32_t seen[64];          // tiny hash set of reported (pc, kind, write)
    uint32_t dirty_lo;          // shadow offsets poisoned since the last reset
    uint32_t dirty_hi;
    // ---- allocation tracking and report detail (wiki EMU-3074); appended so the offsets above
    // (used by rt_asan_asm.S) are unchanged
    uint32_t pending_lr;
    uint32_t n_alloc;           // allocations this execution (last seq)
    uint32_t n_free;            // frees of live blocks this execution (last free seq)
    uint32_t n_blocks;          // records in blocks[] (min(n_alloc, ASAN_MAX_BLOCKS))
    uint32_t live_overflow;     // a live allocation could not be tracked (tables full)
    AsanBlock blocks[ASAN_MAX_BLOCKS];
    uint32_t n_live;            // live allocations, sorted by start (indices into blocks[])
    uint32_t live[ASAN_MAX_REQ];
    // first hard report: nearest block (snapshot at report time) and range scan
    uint32_t first_region_seq;  // invalid-free: seq of the live block containing the pointer
    uint32_t first_has_block;
    AsanBlock first_block;
    uint32_t first_range;       // 1 if first_range_* are valid (mem* or > 4-byte access)
    uint32_t first_range_start;
    uint32_t first_range_len;
    uint32_t first_range_poisoned;
    uint32_t first_n_segs;      // may exceed ASAN_MAX_SEGS (list truncated)
    AsanSeg first_segs[ASAN_MAX_SEGS];
    // ---- replace mode (NN_ASAN_ALLOC=replace, wiki EMU-3076); configuration written by the host
    uint32_t replace;
    uint32_t redzone;
    uint32_t quarantine_size;
    // runtime state, reset per execution
    uint32_t n_arenas;
    AsanArena arenas[ASAN_MAX_POOLS];
    uint32_t n_chunks;
    AsanChunk chunks[ASAN_MAX_CHUNKS];
    uint32_t quarantine_used;
    uint32_t q_head;            // FIFO of blocks[] indices, ring over ASAN_MAX_BLOCKS
    uint32_t q_count;
    uint32_t q[ASAN_MAX_BLOCKS];
    // ---- watchdog oracle (NN_WDT_INSNS, wiki EMU-3077), unit = basic blocks (block_count)
    uint32_t wdt_limit;         // host config, 0 = off
    uint32_t wdt_mark;          // block_count at the last WDT->RR[n] reload write (0 = run start)
    uint32_t wdt_fired;         // set by the host when the limit was exceeded
} __attribute__((packed, aligned(4))) AsanState;

#endif  // ASAN_DEF_H
