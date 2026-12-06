#ifndef ASAN_BLOCK_H
#define ASAN_BLOCK_H

// Redzone sanitizer, load-time rewriting (replaces TrampolineAddition when `asan:` is enabled).
//
// A basic block is split into segments: maximal runs of position-independent instructions
// (no PC-relative reads, no cbz/cbnz, nothing inside an IT block) of at least 4 bytes, not
// crossing a HAL/nop/return-zero hook address. A segment is moved into a trampoline when it
// carries the block's coverage (first segment, as TrampolineAddition), an instrumentable memory
// access, or a sanitizer call hook. In the trampoline every instrumentable load/store is preceded
// by a fixed check stub
//     push {r0,r1,lr}; <r0 = effective address>; movw/movt r1, ASAN_SITE; movw/movt lr, check|1;
//     blx lr; pop.w {r0,r1,lr}
// (RUNTIME_asan_check preserves every register and the flags), immediate branches are re-encoded
// (b / b<c> become ldr.w pc literals, bl is re-targeted), and the segment ends with a jump back.
// The original bytes become `b.w trampoline` + nops. SP-based accesses are not checked
// (no stack redzones); IT-block and isolated (< 4-byte segment) accesses stay unchecked and are
// counted in the load summary.

#include "en_global.h"
#include "en_config.h"
#include "addition.h"
#include "trampoline.h"
#include "capstone/capstone.h"

#include <map>
#include <set>
#include <vector>

namespace khost {

struct AsanLoadStats {
    uint32_t blocks = 0;
    uint32_t segments = 0;
    uint32_t mem_total = 0;
    uint32_t mem_checked = 0;
    uint32_t mem_sp = 0;
    uint32_t mem_skip_range = 0;
    uint32_t mem_it = 0;
    uint32_t mem_small = 0;
    uint32_t mem_unsupported = 0;
    uint32_t overlap_dropped = 0;
    uint32_t hooks_placed = 0;
};

class AsanBlockAddition : public Addition {
public:
    AsanBlockAddition(Loader *loader, void *binary, BasicBlock basic_block);
    virtual ~AsanBlockAddition();
    virtual void *bytecode() override final;
    virtual void set_addr(uint32_t addr) override final;

    static AsanLoadStats stats;
    // call hooks still unplaced after all blocks were processed (must be empty)
    static std::vector<uint32_t> unplaced_hooks();
    static void print_stats();

private:
    enum Kind { K_PLAIN, K_BRANCH, K_BCOND, K_BL, K_NONRELOC, K_IT };
    struct Mem {
        bool check = false;
        bool write = false;
        uint32_t size = 0;
        int base = -1;          // r0..r12, 14 = lr
        int index = -1;
        uint32_t shift = 0;
        bool sub = false;       // index subtracted / negative displacement
        int32_t disp = 0;       // EA = base +/- disp (disp already signed)
        bool ldm = false;       // EA = base (ia) or base - size (db)
        bool db = false;
    };
    struct Ins {
        uint32_t addr;
        uint32_t size;
        uint8_t bytes[4];
        Kind kind;
        uint32_t target = 0;    // branch target
        uint32_t cond = 14;
        Mem mem;
        std::vector<uint32_t> hooks;   // runtime functions to call before this insn
    };
    struct Seg {
        size_t first;
        size_t last;            // inclusive
        bool cov;
    };

    virtual uint32_t calc_size() override final;
    std::vector<uint8_t> emit(bool final_pass);
    void classify(cs_insn *insn, Ins &ins);
    void patch_detours();

    void *_binary;
    BasicBlock _block;
    std::vector<Ins> _insns;
    std::vector<Seg> _segs;
    std::vector<uint32_t> _seg_off;     // trampoline offset of each segment
    PrologueAddition *_prologue;
    CoverageAddition *_coverage;
    EpilogueAddition *_epilogue;

    static std::set<uint32_t> _claimed;             // halfwords already moved by a segment
    static std::map<uint32_t, std::vector<uint32_t>> *_hook_map;
    static std::set<uint32_t> _hooks_placed;
    static std::set<uint32_t> _break_addrs;
    static std::set<uint32_t> _replace_fns;         // hooks that return to the caller (EMU-3076)
    static void init_static();
};

}  // namespace khost

#endif  // ASAN_BLOCK_H
