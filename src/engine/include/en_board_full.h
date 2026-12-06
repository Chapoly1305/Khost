#ifndef EN_BOARD_FULL_H
#define EN_BOARD_FULL_H

#if KVM_OPEN_DEBUG
	#include "autogen_rt_full_debug.h"
#else
	#include "autogen_rt_full_normal.h"
#endif
#include "en_board.h"
#include "en_cpu_full.h"

#include <sys/ipc.h>
#include <sys/shm.h>

namespace khost {

/// @brief virtual machine for fully virtualized firmware
class BoardFull : public Board {
public:
    BoardFull();
    virtual ~BoardFull();

    inline CPUFull *cpu() { return _cpu; }
    virtual FirmwareState *firmware_state() override;
    virtual void reset_firmware_state() override;
    // redzone sanitizer result of the last run (asan_def.h); false if asan is off
    bool asan_report(FILE *fp);
    // watchdog oracle (wiki EMU-3077): called at the block-budget bkpt; true (and a hard
    // wdt-starve report recorded) if NN_WDT_INSNS blocks passed since the last WDT reload
    bool asan_wdt_check(uint32_t pc);
    bool asan_wdt_fired();
    // hang signature (wiki EMU-3077): re-run the input single-stepped with a shadow call stack
    // and print the ==HANG== line
    bool hang_signature(uint8_t *buffer, uint32_t size, FILE *fp);
    bool asan_hard();

    // statefile and fuzzware model
    bool create_statefile(std::string file_path);
    bool update_fuzzware_model();
    
    // interact with fuzzer
    uint32_t error_pc() { return 0; }
    void report_coverage();

    // reset and run
    virtual bool reset(uint8_t *buffer, uint32_t size) override;
	bool reset_hooks();
    virtual int run() override;
	uint8_t *rt_buffer = 0;
	uint32_t *rt_size = 0;
    uint32_t *rt_cur = 0;

protected:
    // init operations
    virtual bool init_memory_backends() override;
    virtual bool init_runtime_state() override;
    virtual bool init_vcpu() override;
    virtual bool init_devices() override;

private:
    // memory backends
    void *_on_chip_device_backend = nullptr;
    void *_off_chip_device_backend = nullptr;
    uint8_t *_afl_area_ptr = nullptr;

    CPUFull *_cpu;

    void init_page_table();
    void load_input(uint8_t *buffer, uint32_t size);
    bool init_signal();
};

}  // namespace khost

#endif  // EN_BOARD_FULL_H
