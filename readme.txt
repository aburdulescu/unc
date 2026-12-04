Transfer files (resumable, durable, chunked).

unc recv DIRPATH
unc send FILEPATH

Build:

cc -Wall -Wextra -Wshadow -Werror -Wpedantic -Wformat=2 -Wvla -Wnull-dereference -Wstrict-prototypes -Wmissing-prototypes -Wold-style-definition -Wundef -Wwrite-strings -Wpointer-arith -Wswitch-enum -Wimplicit-fallthrough -Wdouble-promotion -Wfloat-equal -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -g -fsanitize=undefined,address
cc -Wall -Wextra -Wshadow -Werror -Wpedantic -Wformat=2 -Wvla -Wnull-dereference -Wstrict-prototypes -Wmissing-prototypes -Wold-style-definition -Wundef -Wwrite-strings -Wpointer-arith -Wswitch-enum -Wimplicit-fallthrough -Wdouble-promotion -Wfloat-equal -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -O3 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
zig build

Test:

Test harness in zig, runs receiver and sender, injects faults and verifies behaviour.
