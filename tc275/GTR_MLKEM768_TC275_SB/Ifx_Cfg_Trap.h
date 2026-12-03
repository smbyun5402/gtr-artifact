#ifndef GTR_CFG_TRAP_H
#define GTR_CFG_TRAP_H
/* Store public trap metadata only; never dump key-bearing target RAM. */
void gtr_record_trap(unsigned int, unsigned int, unsigned int);
#define GTR_TRAP(w) gtr_record_trap((w).tClass, (w).tId, (w).tAddr)
#define IFX_CFG_CPU_TRAP_MME_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_IPE_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_IE_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_CME_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_BE_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_ASSERT_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_NMI_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_SYSCALL_CPU0_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_SYSCALL_CPU1_HOOK(w) GTR_TRAP(w)
#define IFX_CFG_CPU_TRAP_SYSCALL_CPU2_HOOK(w) GTR_TRAP(w)
#endif
