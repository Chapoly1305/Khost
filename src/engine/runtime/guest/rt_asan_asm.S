@ Redzone sanitizer fast path (see common/asan_def.h).
@ Called from rewritten windows with
@   r0 = effective address, r1 = ASAN_SITE(orig_pc, write, size), lr = return.
@ Preserves every register and the flags. Outside RAM -> ok; size <= 4 and the shadow of the
@ first and last byte are 0 -> ok; anything else -> asan_slow(addr, site) in C.
    .syntax unified
    .arch armv7-a
    .thumb
    .section .rt_dmz_handler, "ax"
    .global RUNTIME_asan_check
    .type RUNTIME_asan_check, %function
    .thumb_func
RUNTIME_asan_check:
    push    {r2, r3, r4, r5}
    mrs     r3, apsr
    ldr     r4, =RUNTIME_asan_state
    ldr     r5, [r4, #0x0c]         @ ram_base
    subs    r2, r0, r5
    ldr     r5, [r4, #0x10]         @ ram_size
    cmp     r2, r5
    bhs     1f
    uxtb    r5, r1                  @ size
    cmp     r5, #4
    bhi     2f
    ldr     r4, =RUNTIME_asan_shadow
    add     r4, r4, r2
    ldrb    r2, [r4]
    cbnz    r2, 2f
    add     r4, r4, r5
    ldrb    r2, [r4, #-1]
    cbnz    r2, 2f
1:  msr     APSR_nzcvqg, r3
    pop     {r2, r3, r4, r5}
    bx      lr
2:  push    {r0, r1, r3, r12, lr}
    mov     r5, sp
    bic     r2, r5, #7
    mov     sp, r2
    bl      asan_slow
    mov     sp, r5
    pop     {r0, r1, r3, r12, lr}
    b       1b
    .ltorg
    .size RUNTIME_asan_check, .-RUNTIME_asan_check
