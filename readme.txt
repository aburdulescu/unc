Transfer files (resumable, durable, chunked).

unc recv DIRPATH [PORT]
unc send ADDRESS [PORT] FILEPATH

Build:

cc -O2 unc.c -o unc

One C99 file with POSIX 2008, no dependencies, no build system needed.
