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

zig build unit                  unit checks: parsers, names, resume model
zig build e2e                   end-to-end tests
zig build e2e -- -k resume      only tests whose name contains "resume"
zig build fuzz                  fuzzing through the sockets
zig build bench                 time transfers with an optimised build

unit, e2e and fuzz use AddressSanitizer and UBSan, so they also need cc.

See tests/readme.txt.
