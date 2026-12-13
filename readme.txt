Transfer files (resumable, durable, chunked).

unc recv DIRPATH [PORT]
unc send ADDRESS [PORT] FILEPATH

PORT defaults to 10224 on both sides.

Build:

cc -O2 unc.c -o unc

One C99 file with POSIX 2008, no dependencies, no build system needed.

Cross-compile and develop:

zig build                       all targets, into zig-out/bin
zig build -Dtarget=linux-arm    one target (-Dtarget=list shows them)

build.zig holds the strict warning flags used for development; the
tests build with the same flags.

Test:

python3 tests/unc_test.py --unit

See tests/README.txt.
