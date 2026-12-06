// Redzone sanitizer, load-time rewriting. See include/asan_block.h for the scheme and
// common/asan_def.h for the runtime side.
#include "asan_block.h"
#include "loader.h"
#include "asan_def.h"
#if KVM_OPEN_DEBUG
    #include "autogen_rt_full_debug.h"
#else
    #include "autogen_rt_full_normal.h"
#endif

#include <string>

namespace khost {

AsanLoadStats AsanBlockAddition::stats;
std::set<uint32_t> AsanBlockAddition::_claimed;
std::map<uint32_t, std::vector<uint32_t>> *AsanBlockAddition::_hook_map = nullptr;
std::set<uint32_t> AsanBlockAddition::_hooks_placed;
std::set<uint32_t> AsanBlockAddition::_break_addrs;
std::set<uint32_t> AsanBlockAddition::_replace_fns;

// ---- Thumb-2 encoders -----------------------------------------------------------------------

static void put16(std::vector<uint8_t> &o, uint16_t h) {
    o.push_back(h & 0xff);
    o.push_back(h >> 8);
}
static void put32(std::vector<uint8_t> &o, uint16_t h1, uint16_t h2) {
    put16(o, h1);
    put16(o, h2);
}
static void put_word(std::vector<uint8_t> &o, uint32_t w) {
    for (int i = 0; i < 4; i++) o.push_back((w >> (8 * i)) & 0xff);
}
// movw (op 0xF240) / movt (op 0xF2C0)
static void put_mov16(std::vector<uint8_t> &o, uint16_t op, int rd, uint32_t v) {
    put32(o, op | (((v >> 11) & 1) << 10) | ((v >> 12) & 0xF),
          (((v >> 8) & 7) << 12) | (rd << 8) | (v & 0xFF));
}
static void put_mov32(std::vector<uint8_t> &o, int rd, uint32_t v) {
    put_mov16(o, 0xF240, rd, v & 0xffff);
    put_mov16(o, 0xF2C0, rd, v >> 16);
}
// addw (0xF200) / subw (0xF2A0) rd, rn, #imm12
static void put_addw(std::vector<uint8_t> &o, bool sub, int rd, int rn, uint32_t imm) {
    put32(o, (sub ? 0xF2A0 : 0xF200) | (((imm >> 11) & 1) << 10) | rn,
          (((imm >> 8) & 7) << 12) | (rd << 8) | (imm & 0xFF));
}
// add.w / sub.w rd, rn, rm, lsl #s
static void put_add_reg(std::vector<uint8_t> &o, bool sub, int rd, int rn, int rm, uint32_t s) {
    put32(o, (sub ? 0xEBA0 : 0xEB00) | rn,
          (((s >> 2) & 7) << 12) | (rd << 8) | ((s & 3) << 6) | rm);
}
// BL / B.W (T1 / T4); returns false if out of range
static bool put_bl(std::vector<uint8_t> &o, uint32_t src, uint32_t dst, bool link) {
    int64_t off = (int64_t)dst - ((int64_t)src + 4);
    if (off < -(1 << 24) || off >= (1 << 24)) {
        return false;
    }
    uint32_t u = (uint32_t)off;
    uint32_t s = (u >> 24) & 1, i1 = (u >> 23) & 1, i2 = (u >> 22) & 1;
    uint32_t j1 = 1 - (i1 ^ s), j2 = 1 - (i2 ^ s);
    put32(o, 0xF000 | (s << 10) | ((u >> 12) & 0x3FF),
          (link ? 0xD000 : 0x9000) | (j1 << 13) | (j2 << 11) | ((u >> 1) & 0x7FF));
    return true;
}
static int64_t sext(uint64_t v, int bits) {
    uint64_t m = 1ull << (bits - 1);
    return (int64_t)((v ^ m) - m);
}

static const uint16_t NOP = 0xBF00;

// register id -> number (r0..r12, sp 13, lr 14, pc 15), -1 otherwise
static int regnum(int r) {
    if (r >= ARM_REG_R0 && r <= ARM_REG_R12) return r - ARM_REG_R0;
    if (r == ARM_REG_SP) return 13;
    if (r == ARM_REG_LR) return 14;
    if (r == ARM_REG_PC) return 15;
    return -1;
}

// ---- static configuration -------------------------------------------------------------------

void AsanBlockAddition::init_static() {
    if (_hook_map) {
        return;
    }
    _hook_map = new std::map<uint32_t, std::vector<uint32_t>>();
    AsanConfig *a = CONFIG.asan();
    if (a->has_pool && a->replace) {
        // NN_ASAN_ALLOC=replace (wiki EMU-3076): the entry hooks serve the request and return to
        // the caller; the exit hooks are never reached and not placed
        (*_hook_map)[a->pool.alloc_entry].push_back(RT_FULL_asan_replace_alloc | 1);
        (*_hook_map)[a->pool.free_entry].push_back(RT_FULL_asan_replace_free | 1);
        _replace_fns.insert(RT_FULL_asan_replace_alloc | 1);
        _replace_fns.insert(RT_FULL_asan_replace_free | 1);
    } else if (a->has_pool) {
        (*_hook_map)[a->pool.alloc_entry].push_back(RT_FULL_asan_alloc_entry | 1);
        (*_hook_map)[a->pool.alloc_exit].push_back(RT_FULL_asan_alloc_exit | 1);
        (*_hook_map)[a->pool.free_entry].push_back(RT_FULL_asan_free_entry | 1);
        (*_hook_map)[a->pool.free_exit].push_back(RT_FULL_asan_free_exit | 1);
    }
    for (auto f: a->memcpy_fns) (*_hook_map)[f].push_back(RT_FULL_asan_memcpy | 1);
    for (auto f: a->memset_fns) (*_hook_map)[f].push_back(RT_FULL_asan_memset | 1);
    // addresses the board patches in place at reset: a segment must start there, never span it
    for (auto &h: *CONFIG.hal_hooks()) _break_addrs.insert(h.first);
    for (auto x: *CONFIG.hook_nop_addrs()) _break_addrs.insert(x);
    for (auto x: *CONFIG.return_zero_addrs()) _break_addrs.insert(x);
}

std::vector<uint32_t> AsanBlockAddition::unplaced_hooks() {
    std::vector<uint32_t> r;
    if (!_hook_map) return r;
    for (auto &h: *_hook_map) {
        if (_hooks_placed.find(h.first) == _hooks_placed.end()) r.push_back(h.first);
    }
    return r;
}

void AsanBlockAddition::print_stats() {
    AsanLoadStats &s = stats;
    printf("INFO  | khost: asan rewrite: %u blocks, %u segments, %u call hooks; memory accesses "
           "%u: checked %u, sp %u, skip-range %u, it-block %u, isolated %u, unsupported %u; "
           "%u overlapping segments dropped\n",
           s.blocks, s.segments, s.hooks_placed, s.mem_total, s.mem_checked, s.mem_sp,
           s.mem_skip_range, s.mem_it, s.mem_small, s.mem_unsupported, s.overlap_dropped);
}

// ---- classification -------------------------------------------------------------------------

void AsanBlockAddition::classify(cs_insn *insn, Ins &ins) {
    ins.addr = insn->address;
    ins.size = insn->size;
    memset(ins.bytes, 0, 4);
    memcpy(ins.bytes, insn->bytes, insn->size > 4 ? 4 : insn->size);
    ins.kind = K_PLAIN;
    uint16_t h1 = ins.bytes[0] | (ins.bytes[1] << 8);
    uint16_t h2 = ins.bytes[2] | (ins.bytes[3] << 8);

    // -- control flow and position dependence, decided on the encoding
    if (ins.size == 2) {
        if ((h1 & 0xFF00) == 0xBF00 && (h1 & 0xF) != 0) {
            ins.kind = K_IT;
            return;
        }
        if ((h1 & 0xF500) == 0xB100) {                       // cbz / cbnz
            ins.kind = K_NONRELOC;
            return;
        }
        if ((h1 & 0xF000) == 0xD000 && ((h1 >> 8) & 0xF) < 0xE) {
            ins.kind = K_BCOND;
            ins.cond = (h1 >> 8) & 0xF;
            ins.target = ins.addr + 4 + (uint32_t)sext((h1 & 0xFF) << 1, 9);
            return;
        }
        if ((h1 & 0xF800) == 0xE000) {
            ins.kind = K_BRANCH;
            ins.target = ins.addr + 4 + (uint32_t)sext((h1 & 0x7FF) << 1, 12);
            return;
        }
        if ((h1 & 0xF800) == 0x4800) {                       // ldr rt, [pc, #imm]
            ins.kind = K_NONRELOC;
            return;
        }
    } else if (ins.size == 4) {
        if ((h1 & 0xF800) == 0xF000 && (h2 & 0x8000)) {
            uint32_t s = (h1 >> 10) & 1, j1 = (h2 >> 13) & 1, j2 = (h2 >> 11) & 1;
            uint32_t op = h2 & 0x5000;
            if (op == 0x5000 || op == 0x1000) {
                uint32_t i1 = 1 - (j1 ^ s), i2 = 1 - (j2 ^ s);
                uint64_t imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12)
                             | ((h2 & 0x7FF) << 1);
                ins.kind = op == 0x5000 ? K_BL : K_BRANCH;
                ins.target = ins.addr + 4 + (uint32_t)sext(imm, 25);
                return;
            }
            if (op == 0x4000) {                              // blx imm (to ARM state)
                ins.kind = K_NONRELOC;
                return;
            }
            uint32_t cond = (h1 >> 6) & 0xF;
            if (cond < 0xE) {
                uint64_t imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((h1 & 0x3F) << 12)
                             | ((h2 & 0x7FF) << 1);
                ins.kind = K_BCOND;
                ins.cond = cond;
                ins.target = ins.addr + 4 + (uint32_t)sext(imm, 21);
                return;
            }
        }
        // literal forms (Rn = pc): load/store single, ldrd, vldr
        if (((h1 & 0xFE00) == 0xF800 && (h1 & 0xF) == 0xF)
            || ((h1 & 0xFE50) == 0xE850 && (h1 & 0xF) == 0xF)
            || ((h1 & 0xFF30) == 0xED10 && (h1 & 0xF) == 0xF)) {
            ins.kind = K_NONRELOC;
            return;
        }
    }
    std::string mn(insn->mnemonic);
    if (mn.compare(0, 3, "adr") == 0) {
        ins.kind = K_NONRELOC;
        return;
    }
    cs_arm *arm = &insn->detail->arm;
    // capstone 6 marks the register list of the 16-bit `pop {..., pc}` as read; pop / ldm never
    // read pc (a load into pc is position independent)
    bool list_load = mn.compare(0, 3, "pop") == 0 || mn.compare(0, 3, "ldm") == 0;
    for (int i = 0; i < arm->op_count; i++) {
        cs_arm_op *op = &arm->operands[i];
        if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC && (op->access & CS_AC_READ)
            && !list_load) {
            ins.kind = K_NONRELOC;
            return;
        }
        if (op->type == ARM_OP_MEM && (op->mem.base == ARM_REG_PC || op->mem.index == ARM_REG_PC)) {
            ins.kind = K_NONRELOC;
            return;
        }
    }

    // -- memory access
    std::string m = mn.substr(0, mn.find('.'));
    Mem &mem = ins.mem;
    bool is_mem = false;
    bool supported = false;
    if (m == "push" || m == "pop" || m == "vpush" || m == "vpop") {
        stats.mem_total++;
        stats.mem_sp++;
        return;
    }
    if (m.compare(0, 3, "ldm") == 0 || m.compare(0, 3, "stm") == 0) {
        is_mem = true;
        if (arm->op_count >= 2 && arm->operands[0].type == ARM_OP_REG) {
            mem.base = regnum(arm->operands[0].reg);
            mem.ldm = true;
            mem.db = m.size() >= 5 && (m.substr(3) == "db" || m.substr(3) == "ea"
                                       || m.substr(3) == "fd");
            mem.write = m[0] == 's';
            mem.size = 4 * (arm->op_count - 1);
            supported = mem.base >= 0 && mem.size <= 255;
        }
    } else if (m.compare(0, 3, "ldr") == 0 || m.compare(0, 3, "str") == 0
               || m == "vldr" || m == "vstr") {
        is_mem = true;
        bool vfp = m[0] == 'v';
        mem.write = vfp ? m[1] == 's' : m[0] == 's';
        if (vfp) {
            std::string ops(insn->op_str);
            mem.size = (!ops.empty() && ops[0] == 'd') ? 8 : 4;
        } else {
            std::string rest = m.substr(3);
            if (rest.compare(0, 2, "ex") == 0) rest = rest.substr(2);
            mem.size = rest.find('d') != std::string::npos ? 8
                     : rest.find('b') != std::string::npos ? 1
                     : rest.find('h') != std::string::npos ? 2 : 4;
        }
        for (int i = 0; i < arm->op_count; i++) {
            cs_arm_op *op = &arm->operands[i];
            if (op->type != ARM_OP_MEM) continue;
            mem.base = regnum(op->mem.base);
            if (op->mem.index != ARM_REG_INVALID) {
                mem.index = regnum(op->mem.index);
                mem.sub = op->subtracted || op->mem.scale == -1;
                mem.shift = op->shift.type == ARM_SFT_LSL ? op->shift.value : 0;
                supported = mem.index >= 0 && mem.index < 13 && mem.shift < 4
                            && (op->shift.type == ARM_SFT_INVALID || op->shift.type == ARM_SFT_LSL);
            } else {
                int32_t d = op->mem.disp;
                if (op->subtracted && d > 0) d = -d;
                mem.disp = arm->post_index ? 0 : d;
                supported = mem.disp > -4096 && mem.disp < 4096;
            }
            break;
        }
        supported = supported && mem.base >= 0;
    } else {
        for (int i = 0; i < arm->op_count; i++) {
            if (arm->operands[i].type == ARM_OP_MEM) {
                is_mem = true;
                mem.base = regnum(arm->operands[i].mem.base);
            }
        }
    }
    if (!is_mem) {
        return;
    }
    stats.mem_total++;
    if (mem.base == 13) {
        stats.mem_sp++;
        return;
    }
    if (!supported || mem.base == 15) {
        stats.mem_unsupported++;
        return;
    }
    if (CONFIG.asan()->skipped(ins.addr)) {
        stats.mem_skip_range++;
        return;
    }
    mem.check = true;   // provisional: cleared below if no segment can carry it
}

// ---- construction / segmentation ------------------------------------------------------------

AsanBlockAddition::AsanBlockAddition(Loader *loader, void *binary, BasicBlock basic_block)
    : Addition(loader), _binary(binary), _block(basic_block) {
    init_static();
    _prologue = new PrologueAddition(loader);
    _coverage = new CoverageAddition(loader);
    _epilogue = new EpilogueAddition(loader);
    stats.blocks++;

    uint32_t load_base = CONFIG.firmware_info()->load_base;
    uint8_t *code = (uint8_t *)binary + (_block.start - load_base);
    cs_insn *buf;
    size_t cnt = cs_disasm(loader->cs(), code, _block.end - _block.start, _block.start, 0, &buf);
    uint32_t it_left = 0;
    for (size_t i = 0; i < cnt; i++) {
        Ins ins;
        classify(&buf[i], ins);
        if (it_left > 0) {
            it_left--;
            if (ins.kind != K_IT) ins.kind = K_IT;
        } else if (ins.kind == K_IT) {
            // number of instructions in the block = mask trailing-one position
            uint32_t mask = ins.bytes[0] & 0xF;
            it_left = 4 - __builtin_ctz(mask);
        }
        auto h = _hook_map->find(ins.addr);
        if (h != _hook_map->end()) ins.hooks = h->second;
        _insns.push_back(ins);
    }
    cs_free(buf, cnt);

    // segments
    std::vector<Seg> cand;
    size_t start = 0, bytes = 0;
    bool open = false;
    auto close = [&](size_t end_excl) {
        if (open && bytes >= 4) cand.push_back(Seg{start, end_excl - 1, false});
        open = false;
        bytes = 0;
    };
    for (size_t i = 0; i < _insns.size(); i++) {
        Ins &ins = _insns[i];
        bool claimed = false;
        for (uint32_t b = 0; b < ins.size; b += 2) {
            if (_claimed.count(ins.addr + b)) claimed = true;
        }
        if (open && _break_addrs.count(ins.addr)) close(i);
        if (ins.kind == K_NONRELOC || ins.kind == K_IT || claimed) {
            if (claimed) stats.overlap_dropped++;
            close(i);
            continue;
        }
        if (!open) {
            open = true;
            start = i;
        }
        bytes += ins.size;
    }
    close(_insns.size());

    bool cov_given = false;
    for (auto &s: cand) {
        bool keep = !cov_given;
        if (!cov_given) {
            s.cov = true;
            cov_given = true;
        }
        for (size_t i = s.first; i <= s.last; i++) {
            if (_insns[i].mem.check || !_insns[i].hooks.empty()) keep = true;
        }
        if (!keep) continue;
        _segs.push_back(s);
        for (size_t i = s.first; i <= s.last; i++) {
            for (uint32_t b = 0; b < _insns[i].size; b += 2) _claimed.insert(_insns[i].addr + b);
        }
    }
    stats.segments += _segs.size();

    // final accounting: accesses no segment carries stay unchecked
    std::vector<bool> carried(_insns.size(), false);
    for (auto &s: _segs) {
        for (size_t i = s.first; i <= s.last; i++) carried[i] = true;
    }
    for (size_t i = 0; i < _insns.size(); i++) {
        Ins &ins = _insns[i];
        if (carried[i]) {
            if (ins.mem.check) stats.mem_checked++;
            if (!ins.hooks.empty()) {
                _hooks_placed.insert(ins.addr);
                stats.hooks_placed += ins.hooks.size();
            }
        } else {
            if (ins.mem.check) {
                if (ins.kind == K_IT) stats.mem_it++;
                else stats.mem_small++;
            }
            ins.mem.check = false;
            ins.hooks.clear();
        }
    }
}

AsanBlockAddition::~AsanBlockAddition() {
    delete _prologue;
    delete _coverage;
    delete _epilogue;
}

// ---- code generation ------------------------------------------------------------------------

std::vector<uint8_t> AsanBlockAddition::emit(bool final_pass) {
    std::vector<uint8_t> o;
    uint32_t base = final_pass ? addr() : 0;
    _seg_off.clear();

    auto append_addition = [&](Addition *a) {
        if (final_pass) {
            void *p = a->bytecode();
            o.insert(o.end(), (uint8_t *)p, (uint8_t *)p + a->size());
            munmap(p, a->size());
        } else {
            o.insert(o.end(), a->size(), 0);
        }
    };
    // [nop]; ldr.w pc, [pc, #0]; .word dst|1   (ldr 4-aligned: addr() is 4-aligned)
    auto jump_len = [&](size_t off) -> uint32_t { return (off % 4 ? 2 : 0) + 8; };
    auto put_jump = [&](uint32_t dst) {
        if (o.size() % 4) put16(o, NOP);
        put32(o, 0xF8DF, 0xF000);
        put_word(o, dst | 1);
    };

    for (auto &s: _segs) {
        _seg_off.push_back(o.size());
        if (s.cov) {
            append_addition(_prologue);
            append_addition(_coverage);
            append_addition(_epilogue);
        }
        for (size_t i = s.first; i <= s.last; i++) {
            Ins &ins = _insns[i];
            for (uint32_t fn: ins.hooks) {
                if (_replace_fns.count(fn)) {
                    // replacing hook at a function entry: r0 = fn(r0, r1, r2, firmware lr), then
                    // return to the caller (callee-saved registers and sp untouched)
                    put32(o, 0xE92D, 0x500F);    // push.w {r0-r3, ip, lr}
                    put32(o, 0xF3EF, 0x8C00);    // mrs ip, apsr
                    put32(o, 0xE92D, 0x5000);    // push.w {ip, lr}
                    put32(o, 0xF8DD, 0x301C);    // ldr.w r3, [sp, #28]  = firmware lr
                    put_mov32(o, 12, fn);
                    put16(o, 0x47E0);            // blx ip
                    put32(o, 0xE8BD, 0x5000);    // pop.w {ip, lr}
                    put32(o, 0xF38C, 0x8C00);    // msr APSR_nzcvqg, ip
                    put16(o, 0xB001);            // add sp, #4  (drop saved r0: r0 = result)
                    put32(o, 0xE8BD, 0x500E);    // pop.w {r1-r3, ip, lr}
                    put16(o, 0x4770);            // bx lr
                    continue;
                }
                put32(o, 0xE92D, 0x500F);        // push.w {r0-r3, ip, lr}
                put32(o, 0xF3EF, 0x8C00);        // mrs ip, apsr
                put32(o, 0xE92D, 0x5000);        // push.w {ip, lr}  (keeps sp 8-aligned)
                put32(o, 0xF8DD, 0x301C);        // ldr.w r3, [sp, #28]  = firmware lr
                put_mov32(o, 12, fn);
                put16(o, 0x47E0);                // blx ip
                put32(o, 0xE8BD, 0x5000);        // pop.w {ip, lr}
                put32(o, 0xF38C, 0x8C00);        // msr APSR_nzcvqg, ip
                put32(o, 0xE8BD, 0x500F);        // pop.w {r0-r3, ip, lr}
            }
            if (ins.mem.check) {
                Mem &m = ins.mem;
                put16(o, 0xB503);                // push {r0, r1, lr}
                if (m.ldm) {
                    put_addw(o, m.db, 0, m.base, m.db ? m.size : 0);
                } else if (m.index >= 0) {
                    put_add_reg(o, m.sub, 0, m.base, m.index, m.shift);
                } else {
                    put_addw(o, m.disp < 0, 0, m.base, m.disp < 0 ? -m.disp : m.disp);
                }
                put_mov32(o, 1, ASAN_SITE(ins.addr, m.write, m.size));
                put_mov32(o, 14, RT_FULL_asan_check | 1);
                put16(o, 0x47F0);                // blx lr
                put32(o, 0xE8BD, 0x4003);        // pop.w {r0, r1, lr}
            }
            uint32_t reloc = base + o.size();
            if (final_pass) {
                for (uint32_t b = 0; b < ins.size; b++) CONFIG.set_reloc_insn(ins.addr + b, reloc + b);
                for (auto &model_map: *CONFIG.fuzzware_model()) {
                    for (auto &model: model_map.second) {
                        if (model.second->pc == ins.addr) model.second->pc = reloc;
                    }
                }
                auto insn_map = CONFIG.get_incompatible_insn_map();
                auto it = insn_map->find(ins.addr);
                if (it != insn_map->end()) {
                    auto info = it->second;
                    insn_map->erase(it);
                    info->addr = reloc;
                    (*insn_map)[reloc] = info;
                }
                for (auto &x: *CONFIG.hook_exit_addrs()) {
                    if (x == ins.addr) x = reloc;
                }
            }
            switch (ins.kind) {
            case K_BL:
                if (!put_bl(o, reloc, ins.target, true)) {
                    printf("ERROR | khost: asan: bl at 0x%08x out of range from the trampoline\n", ins.addr);
                    exit(-1);
                }
                break;
            case K_BRANCH:
                put_jump(ins.target);
                break;
            case K_BCOND: {
                // b<!c>.n over; [nop]; ldr.w pc, =target
                uint32_t jl = jump_len(o.size() + 2);
                put16(o, 0xD000 | ((ins.cond ^ 1) << 8) | (((jl - 2) / 2) & 0xFF));
                put_jump(ins.target);
                break;
            }
            default:
                o.insert(o.end(), ins.bytes, ins.bytes + ins.size);
                break;
            }
        }
        uint32_t orig_end = _insns[s.last].addr + _insns[s.last].size;
        if (final_pass) {
            CONFIG.set_additional_insn_map(orig_end, base + o.size());
        }
        put_jump(orig_end);
    }
    while (o.size() % 4) put16(o, NOP);
    return o;
}

uint32_t AsanBlockAddition::calc_size() {
    return emit(false).size();
}

void AsanBlockAddition::set_addr(uint32_t addr) {
    Addition::set_addr(addr);
    _coverage->set_addr(addr);
}

void AsanBlockAddition::patch_detours() {
    uint8_t *bin = (uint8_t *)_binary;
    uint32_t load_base = CONFIG.firmware_info()->load_base;
    for (size_t k = 0; k < _segs.size(); k++) {
        Seg &s = _segs[k];
        uint32_t from = _insns[s.first].addr;
        uint32_t len = _insns[s.last].addr + _insns[s.last].size - from;
        std::vector<uint8_t> d;
        if (!put_bl(d, from, addr() + _seg_off[k], false)) {
            printf("ERROR | khost: asan: detour at 0x%08x out of range\n", from);
            exit(-1);
        }
        while (d.size() < len) put16(d, NOP);
        memcpy(bin + (from - load_base), d.data(), len);
    }
}

void *AsanBlockAddition::bytecode() {
    std::vector<uint8_t> code = emit(true);
    if (code.size() != size()) {
        printf("ERROR | khost: asan: trampoline size changed for block 0x%08x (%zu != %u)\n",
               _block.start, code.size(), size());
        exit(-1);
    }
    if (code.empty()) {
        return nullptr;
    }
    patch_detours();
    void *buf = mmap(NULL, code.size(), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memcpy(buf, code.data(), code.size());

    if (CONFIG.option_save_rewrite_result()) {
        FILE *fp = fopen(CONFIG.option_save_rewrite_result_path().c_str(), "a");
        if (fp) {
            fprintf(fp, "asan block @ 0x%08x-0x%08x (%s), trampoline 0x%08x, %zu segments\n",
                    _block.start, _block.end, CONFIG.belonging_symbol(_block.start).c_str(),
                    addr(), _segs.size());
            for (size_t k = 0; k < _segs.size(); k++) {
                fprintf(fp, "  seg 0x%08x..0x%08x -> 0x%08x%s\n", _insns[_segs[k].first].addr,
                        _insns[_segs[k].last].addr + _insns[_segs[k].last].size,
                        addr() + _seg_off[k], _segs[k].cov ? " (coverage)" : "");
            }
            for (auto &ins: _insns) {
                fprintf(fp, "    0x%08x %s%s%s\n", ins.addr,
                        ins.kind == K_NONRELOC ? "nonreloc " : ins.kind == K_IT ? "it " : "",
                        ins.mem.check ? "checked " : "",
                        ins.hooks.empty() ? "" : "hook ");
            }
            fclose(fp);
        }
    }
    return buf;
}

}  // namespace khost
