Resumable, verified file transfer in one C file.

unc recv [-loop] [-addr ADDRESS] [-port PORT] DIRPATH
unc send [-addr ADDRESS] [-port PORT] FILEPATH

On both sides, ADDRESS defaults to 127.0.0.1 and PORT to 24242.

Build:

cc -O2 unc.c -o unc

One C99 file with POSIX 2008, no dependencies, no build system needed.
