/* Exposes XXH3_64bits from the repo's xxhash.h to unc_test.py through ctypes,
 * so the hand-written test client hashes chunks exactly like unc does. */
#include <stddef.h>
#define XXH_INLINE_ALL
#include "xxhash.h"

unsigned long long unc_test_xxh3(const void* data, size_t len)
{
    return (unsigned long long)XXH3_64bits(data, len);
}
