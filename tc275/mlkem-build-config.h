/* Configuration used in the approved build. Original source SHA-256: F0F9B3EC56ED03C0E17DE072DC29095FA13EC27604A1E32C38DC244ECE205902 */
#ifndef GTR_TC275_MLKEM_CONFIG_H
#define GTR_TC275_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX gtr_tc275_mlkem
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ASM
#define MLK_CONFIG_CUSTOM_ZEROIZE
/* TriCore C data layout must be verified against compiler settings/runtime. */
#define MLK_SYS_LITTLE_ENDIAN

#if !defined(__ASSEMBLER__)
#include <stddef.h>
static void mlk_zeroize(void *memory, size_t length)
{
    volatile unsigned char *bytes = (volatile unsigned char *)memory;
    while (length != 0u) {
        *bytes++ = 0u;
        --length;
    }
}
#endif
#endif
