Transfer files (resumable, durable, chunked).

unc recv DIRPATH [PORT]
unc send ADDRESS [PORT] FILEPATH

PORT defaults to 10224 on both sides.

Build:

cc -O2 unc.c -o unc

One C99 file with POSIX 2008, no dependencies, no build system needed.
