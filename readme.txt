Transfer files (resumable, durable, chunked).

unc recv DIRPATH
unc send FILEPATH

Build:

cc -Wall -Wextra -Wshadow -Werror -Wpedantic -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -g -fsanitize=undefined,address
cc -Wall -Wextra -Wshadow -Werror -Wpedantic -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -O3
zig build

Test:

Test harness in zig, runs receiver and sender, injects faults and verifies behaviour.
