#include "en_board_full.h"
#include "asan_def.h"
#if KVM_OPEN_DEBUG
    #include "autogen_rt_full_debug.h"
#else
    #include "autogen_rt_full_normal.h"
#endif

#include <linux/mman.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <errno.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <signal.h>
#include <iostream>
#include <random>
#include <sstream>
#include <map>
#include <vector>
#include <string>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <functional>
#include <set>
#include <cstddef>

namespace khost {

// =============================================================================
// construct and destruct operations

BoardFull::BoardFull() : Board() {}

/// @brief init memory backend for the virtual machine
/// @return true on success, false on fail
bool BoardFull::init_memory_backends() {
    if (!Board::init_memory_backends()) {
        return false;
    }
    uint32_t simple_attr = MAP_SHARED | MAP_ANONYMOUS;

#ifndef DISABLE_APT
    _on_chip_device_backend = mmap(
        NULL, ON_CHIP_DEV_SIZE, PROT_READ | PROT_WRITE, simple_attr, -1, 0
    );
    if (_on_chip_device_backend == MAP_FAILED) {
        error("failed to create memory for on chip device");
        _on_chip_device_backend = nullptr;
        return false;
    }

    _off_chip_device_backend = mmap(
        NULL, VEN_SYS_DEV_END - S_DEV_START + 1, PROT_READ | PROT_WRITE, 
        simple_attr, -1, 0
    );
    if (_off_chip_device_backend == MAP_FAILED) {
        error("failed to create memory for off chip device");
        _off_chip_device_backend = nullptr;
        return false;
    }
    
    if (!submit_memory_region(
        RUNTIME_SLOT+1, RUNTIME_FLAGS, ON_CHIP_DEV_START, 
        _on_chip_device_backend, ON_CHIP_DEV_SIZE
    )) {
        error("failed to submit on-device memory slot");
        return false;
    }

    if (!submit_memory_region(
        RUNTIME_SLOT+2, RUNTIME_FLAGS, S_DEV_START, 
        _off_chip_device_backend, VEN_SYS_DEV_END - S_DEV_START + 1
    )) {
        error("failed to submit off-device memory slot");
        return false;
    }
#endif
    
    char *id_str = getenv("__AFL_SHM_ID");
    if (id_str) {
        uint32_t shm_id = atoi(id_str);
        _afl_area_ptr = (uint8_t *)shmat(shm_id, 0, 0);
        if (!_afl_area_ptr || _afl_area_ptr == (void *)-1) {
            error("failed to map coverage area");
            return false;
        }
    }

    return true;
}

/* AP[2] = 0b0, AP[1:0] = 0b11 */
#define AP_RW               ((0b0 << 15) + (0b11 << 10))
/* AP[2] = 0b1, AP[1:0] = 0b11 */
#define AP_R                ((0b1 << 15) + (0b11 << 10))
/* XN = 0b1 */
#define PER_NX              (0b1 << 4)
/* DOMAIN = 1 */
#define DOMAIN_1            (0b1 << 5)

/// @brief refine the page table, set NX to invalid memory
void BoardFull::init_page_table() {
    auto in_region = [](uint32_t a, uint32_t b, uint32_t c, uint32_t d) -> bool { 
        return a < d && b >= c; 
    };

    uint32_t *page_table = (uint32_t *)gpa_to_hva(RT_FULL_page_table);
    uint32_t firm_start = CONFIG.firmware_info()->load_base;
    uint32_t firm_end = firm_start + CONFIG.firmware_info()->firmware_code_size;
    uint32_t addition_start = CONFIG.firmware_info()->addition_start;
    uint32_t addition_end = addition_start + CONFIG.firmware_info()->addition_size;
    uint32_t runtime_start = RUNTIME_START;
    uint32_t runtime_end = RUNTIME_START + RT_FULL_binary_size;
    uint32_t sect = 0;

    // FLASH area
    for (int i = 0; i < ROM_OR_FLASH_SIZE / PAGE_SIZE; i++) {
        // mark the part in flash but doesn't contain any code as non-execution
        if (!(
            in_region(sect, sect + PAGE_SIZE, firm_start, firm_end) ||
            in_region(sect, sect + PAGE_SIZE, addition_start, addition_end)
        )) {
            page_table[i] |= PER_NX;
        }
        sect = sect + PAGE_SIZE;
    }

    // check if the area is set valid
    sect = 0; 
    for (int i = 0; sect < RUNTIME_START; i++) {
        AddressInfo info = CONFIG.address_info(sect);
        if (info.start == 0 && info.end == 0) {
            // invalid memory area, set to DOMAIN_1
            page_table[i] |= DOMAIN_1;
        } else {
            // valid memory area, set to DOMAIN_0
            if (!info.x) {
                // None Execution
                page_table[i] |= PER_NX;
            }
            if (info.w) {
                // set AP_RW bits
                page_table[i] |= AP_RW;
            } else {
                // set AP_R bits
                page_table[i] |= AP_R;
            }
        }
        sect = sect + PAGE_SIZE;
    }

    // RUNTIME area
    sect = RUNTIME_START;
    for (int i = 0; i < (int)(RUNTIME_SIZE / PAGE_SIZE); i++) {
        if (!in_region(sect, sect + PAGE_SIZE, runtime_start, runtime_end)) {
            page_table[RUNTIME_START/PAGE_SIZE + i] |= PER_NX;
        }
        sect = sect + PAGE_SIZE;
    }
}

/// @brief init state in the runtime
/// @return true on success, false on fail
bool BoardFull::init_runtime_state() {
    // real firmware entry
    write_u32(RT_FULL_firmware_entry, CONFIG.firmware_info()->initial_pc | 0b1);
#if KVM_OPEN_DEBUG
    info("set firmware entry: 0x%08x", CONFIG.firmware_info()->initial_pc | 0b1);
#endif

    // inital sp
    write_u32(RT_FULL_initial_sp, CONFIG.firmware_info()->initial_sp & 0xfffffffc);
#if KVM_OPEN_DEBUG
    info("set initial sp: 0x%08x", CONFIG.firmware_info()->initial_sp & 0xfffffffc);
#endif

    // load base
    write_u32(RT_FULL_load_base, CONFIG.firmware_info()->load_base);
#if KVM_OPEN_DEBUG
    info("set load base: 0x%08x", CONFIG.firmware_info()->load_base);
#endif
    // number of irq
    write_u32(RT_FULL_num_irq, CONFIG.firmware_info()->num_irq);
#if KVM_OPEN_DEBUG
    info("set number of total irq: %d", CONFIG.firmware_info()->num_irq);
#endif
    // enable fuzzware
    write_u32(RT_FULL_use_fuzzware, CONFIG.enable_fuzzware());

    // init firmware info
    uint32_t firm_start = CONFIG.firmware_info()->load_base;
    uint32_t firm_end = firm_start + CONFIG.firmware_info()->firmware_code_size;
    uint32_t addition_start = CONFIG.firmware_info()->addition_start;
    uint32_t addition_end = addition_start + CONFIG.firmware_info()->addition_size;
    CodeRange *code_range = (CodeRange *)gpa_to_hva(RT_FULL_code_range);
    code_range->bin_start = firm_start;
    code_range->bin_end = firm_end;
    code_range->rewrite_start = addition_start;
    code_range->rewrite_end = addition_end;
    flush_memory(RT_FULL_code_range, sizeof(CodeRange));

    // init incompatible instruction list
    uint32_t cnt = 0;
    IncompatibleInsn *insn_list = (IncompatibleInsn *)gpa_to_hva(
        RT_FULL_incompatible_insn_list
    );
    for (auto insn : *CONFIG.get_incompatible_insn_map()) {
        if (cnt == RUNTIME_INCOMPATIBLE_INSN_CNT) {
            error(
                "insn buffer too small: need %ld\n", 
                CONFIG.get_incompatible_insn_map()->size()
            );
            return false;
        }
        memcpy(&insn_list[cnt], insn.second, sizeof(IncompatibleInsn));
        cnt = cnt + 1;
    }
    flush_memory(RT_FULL_incompatible_insn_list, sizeof(IncompatibleInsn)*cnt);
    write_u32(RT_FULL_incompatible_insn_cnt, cnt);
#if KVM_OPEN_DEBUG
    info("%d incompatible instructions loaded to the runtime", cnt);
#endif

    // init fuzzware model
    cnt = 0;
    FuzzwareModelInfo *model_list = (FuzzwareModelInfo *)gpa_to_hva(
        RT_FULL_fuzzware_model_list
    );
    for (auto model_map: *CONFIG.fuzzware_model()) {
        for (auto model: model_map.second) {
            if (cnt == RUNTIME_FUZZWARE_MODEL_CNT) {
                error("fuzzware model buffer too small");
                return false;
            } 
            memcpy(&model_list[cnt], model.second, sizeof(FuzzwareModelInfo));
            cnt = cnt + 1;
        }
    }
    flush_memory(RT_FULL_fuzzware_model_list, sizeof(FuzzwareModelInfo)*cnt);
    write_u32(RT_FULL_fuzzware_model_cnt, cnt);
#if KVM_OPEN_DEBUG
    info("%d fuzzware model loaded to the runtime", cnt);
#endif

    // init the valid memory range
    auto address_vect = *CONFIG.address_info_list();
    AddressRange *info_list = (AddressRange *)gpa_to_hva(RT_FULL_address_range);
    if (address_vect.size() + 1 >= RUNTIME_ADDRESS_RANGE_SIZE) {
        error("address range buffer too small");
        return false;
    }
    for (size_t i = 0; i < address_vect.size(); i++) {
        info_list[i].start = address_vect[i].start;
        info_list[i].end = address_vect[i].end;
#if KVM_OPEN_DEBUG
        info("set valid memory range: [0x%08x, 0x%08x)", info_list[i].start, info_list[i].end);
#endif
    }
    info_list[address_vect.size()].start = 0xffffffff;
    info_list[address_vect.size()].end = 0xffffffff;
    flush_memory(RT_FULL_address_range, sizeof(AddressRange)*RUNTIME_ADDRESS_RANGE_SIZE);

    // refine the page table
    init_page_table();

    // set output config
    write_u32(RT_FULL_output_option, CONFIG.option_output_target());

    // redzone sanitizer configuration (results are cleared per run by HAL_asan_reset)
    AsanState *as = (AsanState *)gpa_to_hva(RT_FULL_asan_state);
    memset(as, 0, sizeof(AsanState));
    AsanConfig *ac = CONFIG.asan();
    if (ac->enabled) {
        as->enabled = 1;
        as->halt = ac->halt;
        as->soft_crash = ac->soft_crash;
        as->nocov = ac->nocov;
        as->replace = ac->replace;
        as->redzone = ac->redzone;
        as->quarantine_size = ac->quarantine;
        as->wdt_limit = ac->wdt_limit;
        as->ram_base = ac->ram_base;
        as->ram_size = ac->ram_size;
        as->pool_size_off = ac->pool.size_off;
        as->pool_free_head_off = ac->pool.free_head_off;
        as->pool_alloc_head_off = ac->pool.alloc_head_off;
        as->pool_ctrl_size = ac->pool.ctrl_size;
        as->n_regions = ac->regions.size();
        for (size_t i = 0; i < ac->regions.size(); i++) {
            as->regions[i].start = ac->regions[i].start;
            as->regions[i].len = ac->regions[i].len;
            as->regions[i].kind = ac->regions[i].kind;
        }
        // ignore PCs are firmware addresses; the runtime sees relocated code at its trampoline
        // address (mem* interceptors report lr - 4), so add every address that maps back to an
        // ignored PC through the reloc maps (the same maps asan_report uses for printing)
        std::vector<uint32_t> ign(ac->ignore.begin(), ac->ignore.end());
        for (uint32_t pc: ac->ignore) {
            for (auto *m: {CONFIG.reloc_map(), CONFIG.additional_reloc_map()}) {
                for (const auto &[from, to]: *m) {
                    if (to == pc && from != pc) ign.push_back(from);
                }
            }
        }
        if (ign.size() > ASAN_MAX_IGNORE) {
            printf("WARN  | khost: asan ignore list truncated to %d of %zu addresses\n",
                   ASAN_MAX_IGNORE, ign.size());
            ign.resize(ASAN_MAX_IGNORE);
        }
        as->n_ignore = ign.size();
        for (size_t i = 0; i < ign.size(); i++) {
            as->ignore[i] = ign[i];
        }
    }
    flush_memory(RT_FULL_asan_state, sizeof(AsanState));

    return true;
}

static const char *asan_kind_name(uint32_t k) {
    switch (k) {
    case ASAN_K_SOFT: return "soft-redzone";
    case ASAN_K_REDZONE: return "redzone";
    case ASAN_K_HEADER: return "pool-header";
    case ASAN_K_FREE: return "pool-free";
    case ASAN_K_TAIL: return "pool-alloc-tail";
    case ASAN_K_CORRUPT: return "pool-corrupt";
    case ASAN_K_DOUBLE_FREE: return "freed";
    case ASAN_K_QUARANTINE: return "quarantine";
    case ASAN_K_WILD: return "wild";
    default: return "?";
    }
}

// region of a wild-length report (EMU-3508): `huge` = length larger than RAM, `ram-end` = starts
// in RAM and runs past its end
static const char *asan_wild_region(uint32_t n) {
    return n > CONFIG.asan()->ram_size ? "huge" : "ram-end";
}

// region names of the report detail lines (wiki EMU-3074; same names as the SAFIREFUZZ fork)
static std::string asan_region_name(uint32_t kind, uint32_t seq) {
    switch (kind) {
    case 0: return seq ? "block#" + std::to_string(seq) : "ok";
    case ASAN_K_SOFT: return "soft-redzone";
    case ASAN_K_REDZONE: return "redzone";
    case ASAN_K_HEADER: return "pool-header";
    case ASAN_K_FREE: return "pool-free";
    case ASAN_K_TAIL: return "past-requested";
    case ASAN_K_QUARANTINE: return seq ? "freed#" + std::to_string(seq) : "quarantine";
    default: return "?";
    }
}

/// `block:` / `freed:` continuation lines for a report at addr (wiki EMU-3074)
static void asan_print_block(FILE *fp, uint32_t addr, const AsanBlock *b) {
    const char *rel;
    uint32_t n;
    if (addr < b->start) {
        rel = "before";
        n = b->start - addr;
    } else if (addr < b->end) {
        rel = "inside";
        n = addr - b->start;
    } else {
        rel = "past";
        n = addr - b->end;
    }
    fprintf(fp, "==ASAN==   block: 0x%08x is %u bytes %s the %u-byte block [0x%08x,0x%08x) "
            "(requested %u) alloc #%u lr=0x%05x\n", addr, n, rel, b->end - b->start, b->start,
            b->end, b->req, b->seq, CONFIG.reloc_pc(b->lr));
    if (b->free_seq) {
        fprintf(fp, "==ASAN==   freed: free #%u lr=0x%05x\n", b->free_seq, CONFIG.reloc_pc(b->free_lr));
    }
}

/// @brief true when the sanitizer is on and the current run has a hard report
bool BoardFull::asan_hard() {
    if (!CONFIG.asan()->enabled) {
        return false;
    }
    // called after every run: refresh only the word read, not the whole state
    flush_memory(RT_FULL_asan_state + offsetof(AsanState, hard), sizeof(uint32_t));
    return ((AsanState *)gpa_to_hva(RT_FULL_asan_state))->hard != 0;
}

bool BoardFull::asan_report(FILE *fp) {
    if (!CONFIG.asan()->enabled) {
        return false;
    }
    flush_memory(RT_FULL_asan_state, sizeof(AsanState));
    AsanState *as = (AsanState *)gpa_to_hva(RT_FULL_asan_state);
    if (as->hard) {
        if (as->first_kind == ASAN_K_CORRUPT) {
            fprintf(fp, "==ASAN== pool-corrupt link=0x%08x pool=0x%08x\n", as->first_addr, as->first_extra);
        } else if (as->first_kind == ASAN_K_WDT) {
            fprintf(fp, "==ASAN== wdt-starve count=%u pc=0x%05x region=wdt\n", as->first_addr,
                    CONFIG.reloc_pc(as->first_pc));
        } else if (as->first_kind == ASAN_K_DOUBLE_FREE || as->first_kind == ASAN_K_INVALID_FREE) {
            // free checks (wiki EMU-3075): pc = caller LR; invalid-free keeps the shadow kind of
            // the pointer in the size field
            bool dbl = as->first_kind == ASAN_K_DOUBLE_FREE;
            fprintf(fp, "==ASAN== %s addr=0x%08x pc=0x%05x region=%s\n",
                    dbl ? "double-free" : "invalid-free", as->first_addr,
                    CONFIG.reloc_pc(as->first_pc),
                    dbl ? "freed" : asan_region_name(as->first_size, as->first_region_seq).c_str());
            if (as->first_has_block) {
                asan_print_block(fp, as->first_addr, &as->first_block);
            }
        } else if (as->first_kind == ASAN_K_WILD) {
            fprintf(fp, "==ASAN== wild-length addr=0x%08x size=%u pc=0x%05x region=%s (mem* n=%u)\n",
                    as->first_addr, as->first_size, CONFIG.reloc_pc(as->first_pc),
                    asan_wild_region(as->first_size), as->first_extra);
        } else {
            // mem* interceptors report lr - 4, which is a trampoline address when the call was
            // relocated: map it back to the original call site
            // replace mode: an access to a quarantined block is a use-after-free (EMU-3076)
            if (as->first_kind == ASAN_K_QUARANTINE) {
                fprintf(fp, "==ASAN== use-after-free addr=0x%08x size=%u pc=0x%05x region=%s",
                        as->first_addr, as->first_size, CONFIG.reloc_pc(as->first_pc),
                        asan_kind_name(as->first_kind));
            } else {
                fprintf(fp, "==ASAN== oob-%s addr=0x%08x size=%u pc=0x%05x region=%s",
                        as->first_write ? "write" : "read", as->first_addr, as->first_size,
                        CONFIG.reloc_pc(as->first_pc), asan_kind_name(as->first_kind));
            }
            if (as->first_extra) fprintf(fp, " (mem* n=%u)", as->first_extra);
            fprintf(fp, "\n");
            if (as->first_has_block) {
                asan_print_block(fp, as->first_addr, &as->first_block);
            }
            if (as->first_range) {
                fprintf(fp, "==ASAN==   range: [0x%08x,0x%08x) %u bytes, %u poisoned:",
                        as->first_range_start, as->first_range_start + as->first_range_len,
                        as->first_range_len, as->first_range_poisoned);
                for (uint32_t i = 0; i < as->first_n_segs && i < ASAN_MAX_SEGS; i++) {
                    fprintf(fp, "%s %s %u", i ? "," : "",
                            asan_region_name(as->first_segs[i].kind, as->first_segs[i].seq).c_str(),
                            as->first_segs[i].len);
                }
                if (as->first_n_segs > ASAN_MAX_SEGS) fprintf(fp, ", ...");
                fprintf(fp, "\n");
            }
        }
    }
    for (uint32_t i = 0; i < as->n_sites && i < ASAN_MAX_SITES; i++) {
        AsanSite *e = &as->sites[i];
        if (e->kind == ASAN_K_CORRUPT) {
            fprintf(fp, "==ASAN== site pool-corrupt link=0x%08x\n", e->addr);
        } else if (e->kind == ASAN_K_DOUBLE_FREE || e->kind == ASAN_K_INVALID_FREE) {
            bool dbl = e->kind == ASAN_K_DOUBLE_FREE;
            fprintf(fp, "==ASAN== site %s addr=0x%08x pc=0x%05x region=%s\n",
                    dbl ? "double-free" : "invalid-free", e->addr, CONFIG.reloc_pc(e->pc),
                    dbl ? "freed" : asan_region_name(e->size, 0).c_str());
        } else if (e->kind == ASAN_K_WDT) {
            fprintf(fp, "==ASAN== site wdt-starve count=%u pc=0x%05x region=wdt\n", e->addr,
                    CONFIG.reloc_pc(e->pc));
        } else if (e->kind == ASAN_K_WILD) {
            fprintf(fp, "==ASAN== site wild-length addr=0x%08x size=%u pc=0x%05x region=%s\n",
                    e->addr, e->size, CONFIG.reloc_pc(e->pc), asan_wild_region(e->size));
        } else if (e->kind == ASAN_K_QUARANTINE) {
            fprintf(fp, "==ASAN== site use-after-free addr=0x%08x size=%u pc=0x%05x region=quarantine\n",
                    e->addr, e->size, CONFIG.reloc_pc(e->pc));
        } else {
            fprintf(fp, "==ASAN== site oob-%s addr=0x%08x size=%u pc=0x%05x region=%s\n",
                    e->write ? "write" : "read", e->addr, e->size, CONFIG.reloc_pc(e->pc),
                    asan_kind_name(e->kind));
        }
    }
    fprintf(fp, "==ASAN== summary hard=%u soft=%u sites=%u pools=%u\n",
            as->hard, as->soft, as->n_sites, as->n_pools);
    return true;
}

bool BoardFull::asan_wdt_check(uint32_t pc) {
    AsanConfig *ac = CONFIG.asan();
    if (!ac->enabled || !ac->wdt_limit) {
        return false;
    }
    flush_memory(RT_FULL_asan_state, sizeof(AsanState));
    AsanState *as = (AsanState *)gpa_to_hva(RT_FULL_asan_state);
    uint32_t count = firmware_state()->block_count - as->wdt_mark;
    if (count <= as->wdt_limit) {
        return false;       // the MAX_BLOCK budget itself: an ordinary timeout
    }
    // the bkpt sits in the coverage stub of a trampoline; attribute it to the first relocated
    // firmware instruction after it (the block being entered)
    auto *rm = CONFIG.reloc_map();
    auto it = rm->upper_bound(pc);
    uint32_t fw_pc = it != rm->end() ? it->second : CONFIG.reloc_pc(pc);
    if (as->hard == 0) {
        as->first_pc = fw_pc;
        as->first_addr = count;
        as->first_size = 0;
        as->first_kind = ASAN_K_WDT;
        as->first_write = 0;
        as->first_extra = 0;
        as->first_has_block = 0;
        as->first_range = 0;
    }
    as->hard++;
    if (as->n_sites < ASAN_MAX_SITES) {
        AsanSite *e = &as->sites[as->n_sites];
        e->pc = fw_pc;
        e->addr = count;
        e->size = 0;
        e->kind = ASAN_K_WDT;
        e->write = 0;
    }
    as->n_sites++;
    as->wdt_fired = 1;
    flush_memory(RT_FULL_asan_state, sizeof(AsanState));
    return true;
}

bool BoardFull::asan_wdt_fired() {
    if (!CONFIG.asan()->enabled) {
        return false;
    }
    flush_memory(RT_FULL_asan_state, sizeof(AsanState));
    return ((AsanState *)gpa_to_hva(RT_FULL_asan_state))->wdt_fired != 0;
}

/// @brief init virtual cpu of the firmware
/// @return true on success, false on fail
bool BoardFull::init_vcpu() {
#if KVM_OPEN_DEBUG
    debug("creating vcpu...");    
#endif
    _cpu = new CPUFull(this);
    if (!_cpu->init_succ()) {
        delete _cpu;
        _cpu = nullptr;
        return false;
    }
    return true;
}

/// @brief init virtual devices
/// @return true and always success
bool BoardFull::init_devices() {
    return true;
}

/// @brief destructor
BoardFull::~BoardFull() {
    // clear share memory coverage area
    if (_afl_area_ptr) {
        shmdt(_afl_area_ptr);
    }

    // clear memory
    if (_on_chip_device_backend) {
        munmap(_on_chip_device_backend, ON_CHIP_DEV_SIZE);
    }
    if (_off_chip_device_backend) {
        munmap(_off_chip_device_backend, VEN_SYS_DEV_END - S_DEV_START + 1);
    }

    if (_cpu) {
        delete _cpu;
    }
}

// =============================================================================
// Firmware State Operations

/// @brief get pointer to FirmwareState structure in runtime memory region
/// @return pointer of FirmwareState 
FirmwareState *BoardFull::firmware_state() {
    return (FirmwareState *)(gpa_to_hva(RT_FULL_firmware_state));
}

/// @brief reset FirmwareState structure in runtime memory region
void BoardFull::reset_firmware_state() {
    write_u32(RT_FULL_first_run, first_run());

    // reset the interrupt configure
    uint32_t init_period = CONFIG.fire_after() == (uint32_t)-1 ? CONFIG.init_period() : 0x3f3f3f3f;
    write_u32(RT_FULL_init_period, init_period);
#if KVM_OPEN_DEBUG
    info("set interrupt initial period: %d", init_period);
#endif
}

/// @brief load input into the firmware
/// @param buffer input buffer
/// @param size size of the input
void BoardFull::load_input(uint8_t *buffer, uint32_t size) {
    uint32_t load_size = size < RUNTIME_INPUT_BUFFER_SIZE ? size : RUNTIME_INPUT_BUFFER_SIZE;
    if (load_size != size) {
        error("input buffer too small");
    }

    uint8_t *rt_buffer = (uint8_t *)gpa_to_hva(RT_FULL_input_buffer);
    memcpy(rt_buffer, buffer, load_size);

    uint32_t *rt_size = (uint32_t *)gpa_to_hva(RT_FULL_input_len);
    *rt_size = load_size;

    uint32_t *rt_cur = (uint32_t *)gpa_to_hva(RT_FULL_input_cur);
    *rt_cur = 0;
}


//==============================================================================
// Reset and Execute Operations
//
// reset all hooks
bool BoardFull::reset_hooks() {

   // set report for coverage
   if (_coverage_bpkts.size()) {
       set_coverage_bkpts();
   }

   // set hal hooks
   for (auto hook_item: *CONFIG.hal_hooks()) {
       uint32_t addr = hook_item.first;
       std::string name = hook_item.second;
       bool found = false;
       for (int i = 0; RT_FULL_hal_table[i].addr != 0x0; i++) {
           uint32_t hook_addr = RT_FULL_hal_table[i].addr;
           std::string hook_name = RT_FULL_hal_table[i].name;
           if (hook_name == name) {
#if KVM_OPEN_DEBUG
                info("set hook: 0x%08x->%s", addr, name.c_str());
#endif
               found = true;
               // write to ldr.w pc, =0x????????
               write_u32(addr, 0xf000f8df);
               write_u32(addr+0x4, hook_addr | 0b1);
               break;
           }
       }
       if (!found) {
#if KVM_OPEN_DEBUG
            error("failed to find hal hook: %s", name.c_str());
#endif
            return false;
        }
    }

    // set hook for exit address
    for (auto addr: *CONFIG.hook_exit_addrs()) {
        uint16_t *code = (uint16_t *)gpa_to_hva(addr);
        *code = BKPT_TIMEOUT;
    }

    // set hook for nop address
    // hack: just skip origin operation
    for (auto addr: *CONFIG.hook_nop_addrs()) {
        write_u16(addr, 0xbf00);
    }

    // set hook for return zero address
    // hack: store 0 to r0, bx lr
    for (auto addr: *CONFIG.return_zero_addrs()) {
        //write_u32(addr, 0x20004770);
        write_u32(addr, 0x47702000);
    }
 
    // set hook for null pointer dereference
    uint32_t *code = (uint32_t *)gpa_to_hva(0x0);
    *code = BKPT_ARM_FIRMWARE_CRASH;
    
	rt_buffer = (uint8_t *)gpa_to_hva(RT_FULL_input_buffer);
    rt_size = (uint32_t *)gpa_to_hva(RT_FULL_input_len);
    rt_cur = (uint32_t *)gpa_to_hva(RT_FULL_input_cur);
	
	return true;
}

/// @brief reset the execution state of the board
/// @param buffer buffer of the input
/// @param size size of the input
/// @return true on success, false on fail
bool BoardFull::reset(uint8_t *buffer, uint32_t size) {
    // reload state vars
    reset_firmware_state();

    // set coverage bkpt after we load the memory
    if (first_run()) {
        // hack here: reuse coverage bkpt
        uint32_t tm_begin_addr = CONFIG.time_measure_begin_addr();
        uint32_t tm_end_addr = CONFIG.time_measure_end_addr();
        if (tm_begin_addr != (uint32_t)-1) {
            printf("INFO  | khost: set begin hook @ 0x%08x\n", tm_begin_addr);
            uint32_t code = read_u32(tm_begin_addr);
            _coverage_bpkts[tm_begin_addr] = std::make_pair(_coverage_bpkts.size(), code & 0xffff);
        }
        if (tm_end_addr != (uint32_t)-1) {
            printf("INFO  | khost: set end hook @ 0x%08x\n", tm_end_addr);
            uint32_t code = read_u32(tm_end_addr);
            _coverage_bpkts[tm_end_addr] = std::make_pair(_coverage_bpkts.size(), code & 0xffff);
        }
        uint32_t fire_after_addr = CONFIG.fire_after();
        if (fire_after_addr != (uint32_t)-1) {
#if KVM_OPEN_DEBUG
            info("fire after address 0x%08x", fire_after_addr);
#endif
            if (_coverage_bpkts.find(fire_after_addr) == _coverage_bpkts.end()) {
                uint32_t code = read_u32(fire_after_addr);
                _coverage_bpkts[fire_after_addr] = std::make_pair(_coverage_bpkts.size(), code & 0xffff);
            }
        }

		if(!reset_hooks()) {
			return false;
		}
    } else {
#if KVM_OPEN_DEBUG
		// because set_coverage_map_with_pc with restore original, so we must all hooks when using multi replay
		if(!reset_hooks()) {
			return false;
		}
#endif
	}
	// load input
    uint32_t load_size = size < RUNTIME_INPUT_BUFFER_SIZE ? size : RUNTIME_INPUT_BUFFER_SIZE;
    if (load_size != size) {
		error("input buffer too small");
	}
	memcpy(rt_buffer, buffer, load_size);
	*rt_size = load_size;
	*rt_cur = 0;

    // clear coverage
    _new_hit_coverage_map.clear();

    // reset cpu
    return _cpu->reset();
}

static BoardFull *current_board = nullptr;

/// @brief handle SIGALRM and SIGINT 
/// @param sig signal id
static void signal_handler(int sig) {
    if (sig == SIGALRM) {
        if (current_board) {
            current_board->cpu()->set_running(false);
        }
    }
    if (sig == SIGINT) {
        if (current_board) {
            current_board->cpu()->dump_state();
        }
        printf("ERROR | khost: terminated by user\n");
        exit(-1);
    }
}

/// @brief init signal handler
/// @return true on success, false on fail
bool BoardFull::init_signal() {
    // set SIGALRM handler
    if (signal(SIGALRM, signal_handler) == SIG_ERR) {
        error("failed to set signal SIGALRM handler");
        return false;
    }
    // set SIGINT handler
    if (signal(SIGINT, signal_handler) == SIG_ERR) {
        error("failed to set signal SIGINT handler");
        return false;
    }
    // make sure SIGALARM and SIGINT is unblocked
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigaddset(&set, SIGINT);
    if (pthread_sigmask(SIG_UNBLOCK, &set, NULL) != 0) {
        return false;
    }
    return true;
}

/// @brief run the firmware
/// @return 
///   0(EXIT_OK): firmware request to exit or input is used up
///   1(EXIT_FIRMWARE_CRASH): crash inside the firmware
///   2(EXIT_INTERNAL_CRASH): crash because of the engine
///   3(EXIT_TIMEOUT): thread killed by user or fuzzer
int BoardFull::run() {
#if KVM_OPEN_DEBUG
    info("running start");
#endif
    current_board = this;
    init_signal();

    // run the vcpu
    int ret = _cpu->loop();
    _first_run = false;

    // a hard sanitizer report is a crash however the run ended: only HAL_asan_exit turned it
    // into one, so a run that hit the block budget, the wall-clock alarm or guest_exit() after
    // a hard report (e.g. a pool walk looping on a list the overflow corrupted) came back as a
    // timeout or ok (wiki EMU-3506)
    if ((ret == EXIT_OK || ret == EXIT_TIMEOUT) && asan_hard()) {
        ret = EXIT_FIRMWARE_CRASH;
    }

    // report coverage to share memory
    report_coverage();
    
    switch (ret)
    {
    case EXIT_OK:
#if KVM_OPEN_DEBUG
        info("running exit: EXIT_OK");
#endif
        break;
    case EXIT_TIMEOUT:
#if KVM_OPEN_DEBUG
        info("running exit: EXIT_TIMEOUT");
#endif
        break;
    case EXIT_FIRMWARE_CRASH:
#if KVM_OPEN_DEBUG
        error("running exit: EXIT_FIRMWARE_CRASH");
#endif
        break;
    case EXIT_INTERNAL_CRASH:
#if KVM_OPEN_DEBUG
        error("running exit: EXIT_INTERNAL_CRASH");
#endif
        break;
    case EXIT_MODEL:
#if KVM_OPEN_DEBUG
        error("running exit: EXIT_MODEL");
#endif
        break;
    default:
#if KVM_OPEN_DEBUG
        error("running exit: unknown reason %d", ret);
#endif
        break;
    }

    current_board = nullptr;
    return ret;
}

// =============================================================================
// coverage colletion

/// @brief report coverage to afl
void BoardFull::report_coverage() {
    if (_afl_area_ptr != 0) {
        memcpy(_afl_area_ptr, coverage_map(), COVERAGE_MAP_SIZE);
    }
}

// =============================================================================
// Fuzzware Model

struct HexLine {
    std::vector<uint8_t> line_buffer;

    HexLine() { line_buffer.clear(); }
    void append_u8(uint8_t v) { line_buffer.push_back(v); }
    void append_u16_be(uint16_t v) {
        line_buffer.push_back((v >> 8) & 0xff);
        line_buffer.push_back((v >> 0) & 0xff);
    }
    void append_u16_le(uint16_t v) {
        line_buffer.push_back((v >> 0) & 0xff);
        line_buffer.push_back((v >> 8) & 0xff);
    }
    std::string to_string() {
        std::string ret = ":";
        char buffer[64];
        uint32_t checksum = 0;
        for (size_t i = 0; i < line_buffer.size(); i++) {
            checksum += line_buffer[i];
            sprintf(buffer, "%02x", line_buffer[i]);
            ret.append(buffer);
        }
        checksum = (0x100 - checksum) & 0xff;
        sprintf(buffer, "%02x", checksum);
        ret.append(buffer);
        ret.append("\r\n");
        return ret;
    }
};

static std::vector<HexLine> buffer_to_hex(uint32_t addr, uint8_t *buf, uint32_t sz) {
    std::vector<HexLine> ret;
    // header line
    uint32_t i = 0;
    for (uint32_t base_addr = addr & 0xffff0000; base_addr < addr + sz; base_addr += 0x10000) {
        HexLine head_line;
        head_line.append_u8(0x02); 
        head_line.append_u8(0x00);
        head_line.append_u8(0x00);
        head_line.append_u8(0x04);
        head_line.append_u16_be(base_addr >> 16);
        ret.push_back(head_line);
        // data lines
        uint32_t top = addr + sz < base_addr + 0x10000 ? addr + sz : base_addr + 0x10000;
        for (; addr + i < top; i += 0x10) {
            HexLine data_line;
            data_line.append_u8(0x10);
            data_line.append_u16_be((addr + i) & 0xffff);
            data_line.append_u8(0x00);
            bool need_push = false;
            for (uint32_t j = 0; j < 0x10; j++) {
                uint8_t value = (i + j >= sz) ? 0x0 : buf[i + j];
                if (value) {
                    need_push = true;
                }
                data_line.append_u8(value); 
            }
            if (need_push) {
                ret.push_back(data_line);
            }
        }
    }
    return ret;
} 

/// @brief create fuzzware statefile
/// @param file_path statefile path
/// @return true on succ, false on fail
bool BoardFull::create_statefile(std::string file_path) {
    // create snapshot file at file_path
    std::filesystem::create_directory(
        std::filesystem::path(file_path).parent_path()
    );
    std::ofstream fstream(file_path);
    if (!fstream) {
        printf("failed to write snapshot file to %s", file_path.c_str());
        return false;
    }
    
    // dump registers
    struct { char name[8]; int id; } reg_list[] = {
        { "r0", 0 }, { "r1", 1 }, { "r2", 2 }, { "r3", 3},
        { "r4", 4 }, { "r5", 5 }, { "r6", 6 }, { "r7", 7},
        { "r8", 8 }, { "r9", 9 }, { "r10", 10 }, { "r11", 11},
        { "r12", 12 }, { "lr", 14 }, { "pc", 15 }, { "sp", 13},
    };
    char line_buffer[256];
    uint32_t *context_buffer = (uint32_t *)gpa_to_hva(RT_FULL_firmware_context);
    for (int i = 0; i < 16; i++) {
        uint32_t val = context_buffer[reg_list[i].id];
        if (reg_list[i].id == 14 || reg_list[i].id == 15) {
            val = CONFIG.reloc_pc(context_buffer[reg_list[i].id] & (~0b1)) | 1;
        }
        if (reg_list[i].id == 15) {
#if KVM_OPEN_DEBUG
            info("   working on model for PC=0x%08x\n", val);
#endif
        }
        sprintf(line_buffer, "%s=0x%08x\n", reg_list[i].name, val);
        fstream << line_buffer;
    }
    sprintf(line_buffer, "xpsr=0x%08x\n", _cpu->xpsr());
    fstream << line_buffer;

    // dump memory of original firmware (before patch)
    int code_bin_fd = open(CONFIG.frimware_path().c_str(), O_RDONLY);
    if (code_bin_fd < 0) {
        printf("failed to open firmware binary\n");
        return false;
    }
    void *code_bin_buffer = mmap(NULL, ROM_OR_FLASH_SIZE, 
                                 PROT_READ | PROT_WRITE, 
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (code_bin_buffer == MAP_FAILED) {
        printf("failed to alloc code buffer");
        munmap(code_bin_buffer, ROM_OR_FLASH_SIZE);
        return false;
    }
    uint32_t code_bin_size = read(code_bin_fd, code_bin_buffer, ROM_OR_FLASH_SIZE);
    if (code_bin_size == (ssize_t)-1) {
        printf("failed to read binary code");
        close(code_bin_fd);
        munmap(code_bin_buffer, ROM_OR_FLASH_SIZE);
        return false;
    }
    for (auto lines: buffer_to_hex(
        CONFIG.firmware_info()->load_base, 
        (uint8_t *)code_bin_buffer, code_bin_size
    )) {
        fstream << lines.to_string().c_str();
    }
    close(code_bin_fd);
    munmap(code_bin_buffer, ROM_OR_FLASH_SIZE);
    // dump simple memory
    for (auto lines: buffer_to_hex(
        SRAM_START, (uint8_t *)gpa_to_hva(SRAM_START),
        CONFIG.firmware_info()->initial_sp - SRAM_START + 1
    )) {
        fstream << lines.to_string().c_str();
    }
    // [TODO] dump SCB memory
    uint8_t *scb_buffer = (uint8_t *)malloc(SCB_END - SC_START + 1);
    memset(scb_buffer, 0, SCB_END - SC_START + 1);
    for (auto lines: buffer_to_hex(SC_START, scb_buffer, SCB_END - SC_START + 1)) {
        fstream << lines.to_string().c_str();
    }
    free(scb_buffer);

    fstream << ":00000001FF\r\n";
    fstream.close();
    return true;
}

/// @brief merge two yaml nodes
/// @param a yaml node a
/// @param b yaml node b
/// @return merged yaml node
static YAML::Node merge_yaml(const YAML::Node& a, const YAML::Node& b) {
    YAML::Node result = a;
    for (const auto& it : b) {
        const std::string key = it.first.as<std::string>();
        if (result[key] && result[key].IsMap() && it.second.IsMap()) {
            result[key] = merge_yaml(result[key], it.second);
        } else {
            result[key] = it.second;
        }
    }
    return result;
}

inline static void force_clear_cache(uintptr_t start, uintptr_t end) {
    uint32_t ctr;
    asm("mrs %[ctr], ctr_el0\n\t" : [ctr] "=r" (ctr));

    uintptr_t const dsize = 4 << ((ctr >> 16) & 0xf);
    uintptr_t const isize = 4 << ((ctr >>  0) & 0xf);

    for (uintptr_t dline = start & ~(dsize - 1); dline < end; dline += dsize) {
        asm("dc cvac, %[dline]\n\t" : : [dline] "r" (dline) : "memory");
    }

    asm("dsb ish\n\t" : : : "memory");

    for (uintptr_t iline = start & ~(isize - 1); iline < end; iline += isize) {
        asm("ic ivau, %[iline]\n\t" : : [iline] "r" (iline) : "memory");
    }

    asm("dsb ish\n\t"
        "isb\n\t"
        : : : "memory");
}

/// @brief update the fuzzware model
/// @return true on succ, false on fail
bool BoardFull::update_fuzzware_model() {
	if (!CONFIG.option_auto_model()) {
		return false;
	}
    // create uuid for statefile name 
    std::random_device rand_dev;
    std::mt19937_64 rand_gen(rand_dev());
    std::uniform_int_distribution<uint64_t> rand_dis;
    uint64_t part1 = rand_dis(rand_gen);
    uint64_t part2 = rand_dis(rand_gen);
    std::ostringstream oss;
    oss << std::hex << part1 << part2;
    std::string uuid_str = oss.str().substr(0, 32);
    std::string statefile_path = "/tmp/" + uuid_str + "_statefile.hex";
    std::string output_yml_path = "/tmp/" + uuid_str + "_output.yml";

    // create snapshot file at /tmp/{uuid}_statefile.hex
    if (!create_statefile(statefile_path)) {
        return false;
    }

    // use fuzzware to generate the model
    // cmd: fuzzware_model -c /tmp/{uuid}_output.yml -C config.yml /tmp/{uuid}_statefile.hex
    std::string cmd = (
        "fuzzware_model -c " + output_yml_path
        + " -C " + CONFIG.config_path() + " " + statefile_path
    );
    if (!CONFIG.option_should_target_output(EN_OUTPUT_FUZZWARE)) {
        cmd = cmd + " > /dev/null 2>&1";
    }

    int status = std::system(cmd.c_str());
    if (status != 0) {
        error("failed to run fuzzware modeling command: %s\n", cmd.c_str());
        return false;
    }

    // update model
    YAML::Node config;
    try {
        config = YAML::LoadFile(output_yml_path);
    } catch (...) {
        error("failed to load config from file: %s", output_yml_path.c_str());
        return false;
    }
    YAML::Node fuzzware_model = config["mmio_models"];
    if (fuzzware_model.IsDefined() && !fuzzware_model.IsNull()) {
        for (auto model_by_type: fuzzware_model) {
            std::string name_region = model_by_type.first.as<std::string>();
            for (auto region: fuzzware_model[name_region]) {
                // set basic info of model
                struct FuzzwareModelInfo *model = new FuzzwareModelInfo;
                model->pc          = region.second["pc"].as<unsigned>();
                for (const auto& [key, val] : *CONFIG.reloc_map()) {
                    if (val == model->pc) {
                        model->pc = key;
                    }
                }
                model->addr        = region.second["addr"].as<unsigned>();
                model->access_size = region.second["access_size"].as<int>();
                // bitextract
                if ("bitextract" == name_region) {
                    model->type       = FUZZWARE_BITEXTRACT;
                    model->mask       = region.second["mask"].as<unsigned>();
                    model->size       = region.second["size"].as<int>();
                    model->left_shift = region.second["left_shift"].as<unsigned>();
                }
                // constant
                else if ("constant" == name_region) {
                    model->type = FUZZWARE_CONSTANT;
                    model->val  = region.second["val"].as<unsigned>();
                }
                // passthrough
                else if ("passthrough" == name_region) {
                    model->type     = FUZZWARE_PASSTHROUGH;
                    model->init_val = region.second["init_val"].as<unsigned>();
                }
                // set
                else if ("set" == name_region) {
                    model->type = FUZZWARE_SET;
                    auto value_vec = region.second["vals"].as<std::vector<unsigned>>();
                    for (uint32_t i = 0; i < value_vec.size(); i++) {
                        if (i == RUNTIME_FUZZWARE_SET_SIZE) {
                            printf("fuzzware set size too small\n");
                            return false;
                        }
                        model->vals[i] = value_vec[i];
                    }
                    model->val_cnt = value_vec.size();
                }
                // unmodeled region is fall back to identity
                else {
                    model->type = FUZZWARE_IDENTITY;
                }

                uint32_t *cnt = (uint32_t *)gpa_to_hva(RT_FULL_fuzzware_model_cnt);
                FuzzwareModelInfo *model_list = (FuzzwareModelInfo *)gpa_to_hva(RT_FULL_fuzzware_model_list);
                if (*cnt == RUNTIME_FUZZWARE_MODEL_CNT) {
                    error("fuzzware model buffer too small");
                    exit(-1);
                }
                memcpy(&model_list[*cnt], model, sizeof(FuzzwareModelInfo));
                *cnt = *cnt + 1;

                force_clear_cache(
                    (uintptr_t)&model_list[*cnt], 
                    (uintptr_t)&model_list[*cnt + 1]
                );
                force_clear_cache(
                    (uintptr_t)cnt, 
                    (uintptr_t)((uint64_t)cnt + 0x4)
                );
                delete model;
            }
        }
    }

    // merge config yml
    YAML::Node old_config;
    try {
        old_config = YAML::LoadFile(CONFIG.config_path());
    } catch (...) {
        error("failed to load config from file: %s", CONFIG.config_path().c_str());
        return false;
    }
    YAML::Node merged = merge_yaml(config, old_config);
    std::ofstream fout(CONFIG.config_path());
    fout << merged;
    fout.close();

    // clean the folder
    status = std::system((
        "rm " + statefile_path + " " + output_yml_path
    ).c_str());
    if (status != 0) {
#if KVM_OPEN_DEBUG
        error("failed to clean host tmp folder");
#endif
        return false;
    }
    return true;
}

// =============================================================================
// Hang signature (wiki EMU-3077). KVM runs the guest natively, so there is no per-instruction
// hook in a normal run. After a timeout (or wdt-starve) the input is re-executed once with KVM
// single-stepping (KVM_GUESTDBG_SINGLESTEP). Steps in the runtime and in trampoline code that is
// not a relocated firmware instruction are skipped; a relocated instruction is mapped back to its
// firmware address. The shadow call stack follows the reference t3_unicorn_replay.py hang_sig:
// a BL / BLX <reg> sets a pending return address (instruction address + size); the next firmware
// step is the callee entry and is pushed; a step at the top frame's return address pops it.
// Firmware instructions are counted from the target entry on (as in the reference); b.w detours
// into trampolines are not counted. Stacks are sampled every HANG_STEPS / 64 firmware steps; the chain is the callee-entry prefix
// common to every sample taken in the second half of the firmware steps run (HANG_STEPS, or
// fewer if the input ends earlier), sig = FNV-1a 32 over the entries as u32 LE.
static const uint64_t HANG_STEPS = 2000000;          // firmware instruction steps
static const uint64_t HANG_MAX_TOTAL = 40000000;     // all steps (runtime + trampolines)

bool BoardFull::hang_signature(uint8_t *buffer, uint32_t size, FILE *fp) {
    if (!reset(buffer, size)) {
        return false;
    }
    struct Frame { uint32_t ret, entry; };
    struct Sample { uint64_t n; uint32_t pc; std::vector<Frame> stack; };
    std::vector<Frame> stack{{0xffffffffu, 0}};         // root frame (the harness)
    std::vector<Sample> samples;
    uint64_t n = 0, total = 0;
    const uint64_t every = HANG_STEPS / 64;
    bool pending = false;
    uint32_t pending_ret = 0;
    uint32_t add_start = CONFIG.firmware_info()->addition_start;
    uint32_t add_end = add_start + CONFIG.firmware_info()->addition_size;
    auto *rm = CONFIG.reloc_map();
    auto on_step = [&](uint32_t raw) -> bool {
        total++;
        if (total >= HANG_MAX_TOTAL) {
            return false;
        }
        raw &= ~1u;
        if (raw >= RUNTIME_START) {
            return true;
        }
        if (raw >= add_start && raw < add_end && rm->find(raw) == rm->end()) {
            return true;
        }
        uint16_t h1 = read_u16(raw);
        bool wide = (h1 >> 11) >= 0x1d;
        uint16_t h2 = wide ? read_u16(raw + 2) : 0;
        if (raw < add_start && wide && (h1 & 0xF800) == 0xF000 && (h2 & 0xD000) == 0x9000) {
            // b.w detour of a relocated segment: not a firmware instruction (the relocated copy
            // of the instruction at this address is the next counted step)
            uint32_t sb = (h1 >> 10) & 1, j1 = (h2 >> 13) & 1, j2 = (h2 >> 11) & 1;
            uint32_t imm = (sb << 24) | ((1 - (j1 ^ sb)) << 23) | ((1 - (j2 ^ sb)) << 22)
                         | ((h1 & 0x3FFu) << 12) | ((h2 & 0x7FFu) << 1);
            uint32_t dst = raw + 4 + (uint32_t)(((int32_t)(imm << 7)) >> 7);
            if (dst >= add_start && dst < add_end) {
                return true;
            }
        }
        uint32_t pc = CONFIG.reloc_pc(raw);
        if (pending) {
            stack.push_back({pending_ret, pc});
            pending = false;
        }
        while (stack.size() > 1 && pc == stack.back().ret) {
            stack.pop_back();
        }
        if ((wide && (h1 & 0xF800) == 0xF000 && (h2 & 0xD000) == 0xD000)    // bl
            || (!wide && (h1 & 0xFF80) == 0x4780)) {                          // blx <reg>
            pending = true;
            pending_ret = pc + (wide ? 4 : 2);
        }
        // count firmware instructions inside the target call only (the reference starts at the
        // entry; the harness's RAM-zeroing loop would shift the sampling phase)
        if (stack.size() < 2) {
            return true;
        }
        n++;
        if (n % every == 0) {
            samples.push_back({n, pc, stack});
        }
        return n < HANG_STEPS;
    };
    current_board = this;
    init_signal();
    int ret = _cpu->loop_trace(on_step);
    current_board = nullptr;
    (void)ret;

    // common callee-entry prefix over the late samples (root frame excluded)
    std::vector<uint32_t> chain;
    bool first = true;
    std::vector<const Sample *> late;
    for (auto &smp: samples) {
        if (smp.n > n / 2) late.push_back(&smp);
    }
    for (auto *smp: late) {
        std::vector<uint32_t> e;
        for (size_t i = 1; i < smp->stack.size(); i++) e.push_back(smp->stack[i].entry & ~1u);
        if (first) {
            chain = e;
            first = false;
        } else {
            size_t k = 0;
            while (k < chain.size() && k < e.size() && chain[k] == e[k]) k++;
            chain.resize(k);
        }
    }
    uint32_t h = 0x811C9DC5u;
    for (uint32_t e: chain) {
        for (int b = 0; b < 4; b++) {
            h = (h ^ ((e >> (8 * b)) & 0xff)) * 0x01000193u;
        }
    }
    // pcs: sampled PCs inside the innermost common frame (the pc itself when the sample is at
    // that depth, else the return address of the next deeper call), up to 8, sorted
    std::set<uint32_t> pcs;
    for (auto *smp: late) {
        size_t depth = smp->stack.size() - 1;
        if (depth == chain.size()) pcs.insert(smp->pc);
        else if (depth > chain.size()) pcs.insert(smp->stack[chain.size() + 1].ret);
    }
    fprintf(fp, "==HANG== sig=%08x chain=", h);
    for (size_t i = 0; i < chain.size(); i++) fprintf(fp, "%s0x%x", i ? ">" : "", chain[i]);
    fprintf(fp, " pcs=");
    size_t k = 0;
    for (uint32_t p: pcs) {
        if (k == 8) break;
        fprintf(fp, "%s0x%x", k ? "," : "", p);
        k++;
    }
    fprintf(fp, "\n");
    return true;
}

}  // namespace khost
