/* TC275 ShieldBuddy board adapter. UART pins/configuration follow the
 * pinned Infineon ASCLIN_Shell_UART_1_KIT_TC275_SB example (Boost-1.0). */
#include "gtr_platform.h"
#include "IfxAsclin_Asc.h"
#include "IfxScuCcu.h"
#include "IfxScuWdt.h"
#include "IfxPort.h"
#include <stdarg.h>
#include <stdio.h>
#include <stddef.h>

static IfxAsclin_Asc uart;
static uint8 tx_buffer[256 + sizeof(Ifx_Fifo) + 8];
static uint8 rx_buffer[256 + sizeof(Ifx_Fifo) + 8];
static char log_buffer[512];
uint32 gtr_stm_hz;
uint32 gtr_cpu_hz;
volatile uint32 gtr_trial_context[4];
volatile uint32 gtr_trap_words[8];
extern unsigned char __USTACK0[];
extern unsigned char __USTACK0_END[];

IFX_INTERRUPT(gtr_uart_tx_isr, 0, 8);
void gtr_uart_tx_isr(void) { IfxAsclin_Asc_isrTransmit(&uart); }
IFX_INTERRUPT(gtr_uart_rx_isr, 0, 4);
void gtr_uart_rx_isr(void) { IfxAsclin_Asc_isrReceive(&uart); }
IFX_INTERRUPT(gtr_uart_er_isr, 0, 12);
void gtr_uart_er_isr(void) { IfxAsclin_Asc_isrError(&uart); }

void gtr_uart_init(void)
{
    IfxAsclin_Asc_Config config;
    const IfxAsclin_Asc_Pins pins = {
        .cts = NULL_PTR, .ctsMode = IfxPort_InputMode_pullUp,
        .rx = &IfxAsclin3_RXD_P32_2_IN, .rxMode = IfxPort_InputMode_pullUp,
        .rts = NULL_PTR, .rtsMode = IfxPort_OutputMode_pushPull,
        .tx = &IfxAsclin3_TX_P15_7_OUT, .txMode = IfxPort_OutputMode_pushPull,
        .pinDriver = IfxPort_PadDriver_cmosAutomotiveSpeed1
    };
    gtr_stm_hz = (uint32)IfxScuCcu_getStmFrequency();
    gtr_cpu_hz = (uint32)IfxScuCcu_getCpuFrequency(IfxCpu_ResourceCpu_0);
    IfxAsclin_Asc_initModuleConfig(&config, &MODULE_ASCLIN3);
    config.baudrate.baudrate = 115200;
    config.baudrate.oversampling = IfxAsclin_OversamplingFactor_16;
    config.bitTiming.medianFilter = IfxAsclin_SamplesPerBit_three;
    config.bitTiming.samplePointPosition = IfxAsclin_SamplePointPosition_8;
    config.interrupt.txPriority = 8;
    config.interrupt.rxPriority = 4;
    config.interrupt.erPriority = 12;
    config.interrupt.typeOfService = IfxSrc_Tos_cpu0;
    config.pins = &pins;
    config.txBuffer = tx_buffer;
    config.txBufferSize = 256;
    config.rxBuffer = rx_buffer;
    config.rxBufferSize = 256;
    IfxAsclin_Asc_initModule(&uart, &config);
}

void gtr_log(const char *format, ...)
{
    int i;
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(log_buffer, sizeof(log_buffer), format, arguments);
    va_end(arguments);
    for (i = 0; log_buffer[i] != '\0'; ++i)
        IfxAsclin_Asc_blockingWrite(&uart, (uint8)log_buffer[i]);
    IfxAsclin_Asc_blockingWrite(&uart, '\r');
    IfxAsclin_Asc_blockingWrite(&uart, '\n');
    IfxAsclin_Asc_flushTx(&uart, TIME_INFINITE);
    /* The FIFO can be empty while its final character is still shifting.
       Wait > 2 character times, always outside the measurement window. */
    IfxStm_waitTicks(&MODULE_STM0, (gtr_stm_hz / 1000000u) * 200u);
}

void gtr_wait_for_go(void)
{
    uint8 byte = 0;
    while (byte != (uint8)'G') {
        Ifx_SizeT count = 1;
        IfxAsclin_Asc_read(&uart, &byte, &count, TIME_INFINITE);
    }
}

void gtr_wipe(void *memory, unsigned int bytes)
{
    volatile unsigned char *p = (volatile unsigned char *)memory;
    while (bytes--) *p++ = 0;
    __dsync();
}

int gtr_stack_paint(void)
{
    volatile unsigned char *low = __USTACK0_END;
    volatile unsigned char *sp = (volatile unsigned char *)__get_sp();
    if (sp <= low || sp > __USTACK0 || (__USTACK0 - __USTACK0_END) != 32768)
        return 0;
    /* A10 points below all live frames. Never overwrite current/older frames. */
    while (low < sp) *low++ = 0xA5u;
    __dsync();
    return 1;
}

uint32 gtr_stack_used(void)
{
    const volatile unsigned char *p = __USTACK0_END;
    while (p < __USTACK0 && *p == 0xA5u) ++p;
    return (uint32)(__USTACK0 - p);
}

uint32 gtr_stack_guard_ok(void)
{
    unsigned int i;
    for (i = 0; i < 32; ++i)
        if (((volatile unsigned char *)__USTACK0_END)[i] != 0xA5u) return 0;
    return 1;
}

void gtr_record_trap(unsigned int trapClass, unsigned int trapId, unsigned int address)
{
    gtr_trap_words[0] = 0x47545254u;
    gtr_trap_words[1] = (uint32)IfxCpu_getCoreId();
    gtr_trap_words[2] = trapClass;
    gtr_trap_words[3] = trapId;
    gtr_trap_words[4] = address;
    gtr_trap_words[5] = gtr_trial_context[0];
    gtr_trap_words[6] = gtr_trial_context[1];
    gtr_trap_words[7] = gtr_trial_context[2];
    __dsync();
    /* SDK trap handler subsequently stops in its debug hook. A missing END is
       also recorded by the host as a failed started trial, never discarded. */
}
