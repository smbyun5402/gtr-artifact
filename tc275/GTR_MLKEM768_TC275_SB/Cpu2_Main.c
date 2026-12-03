/* Secondary core performs no measurement and parks without active polling. */
#include "gtr_platform.h"
#include "IfxScuWdt.h"
int core2_main(void)
{
    IfxCpu_disableInterrupts();
    IfxScuWdt_disableCpuWatchdog(IfxScuWdt_getCpuWatchdogPassword());
    IfxCpu_emitEvent(&g_cpuSyncEvent);
    while (1) __wait();
}
