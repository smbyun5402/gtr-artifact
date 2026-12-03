#ifndef GTR_PLATFORM_H
#define GTR_PLATFORM_H
#include "Ifx_Types.h"
#include "IfxCpu.h"
#include "IfxStm.h"
#include <stdint.h>

extern IfxCpu_syncEvent g_cpuSyncEvent;
extern uint32 gtr_stm_hz;
extern uint32 gtr_cpu_hz;
extern volatile uint32 gtr_trial_context[4];
extern volatile uint32 gtr_trap_words[8];
void gtr_uart_init(void);
void gtr_log(const char *format, ...);
void gtr_wait_for_go(void);
void gtr_wipe(void *memory, unsigned int bytes);
int gtr_stack_paint(void);
uint32 gtr_stack_used(void);
uint32 gtr_stack_guard_ok(void);
void gtr_record_trap(unsigned int trapClass, unsigned int trapId, unsigned int address);
#endif
