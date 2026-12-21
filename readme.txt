Resumable, verified file transfer in one C file.

unc recv [-addr ADDRESS] [-port PORT] DIRPATH [-loop]
unc send [-addr ADDRESS] [-port PORT] FILEPATH

On both sides, ADDRESS defaults to 127.0.0.1 and PORT to 24242.
-loop keeps the receiver running, one sender at a time, until you stop it.
The exit status is 0 on success and 1 on any error.

Why:

I had to copy many (hundreds of) ~10 MB files to a machine over a flaky network.
The machine had ssh and scp and no rsync (or anything similar),
but scp starts a file over after every drop,
so I ended up keeping track by hand of what had already arrived.

unc:
- picks up where it stopped
- skips what is already there
- builds anywhere with just a C compiler
- is deployed just by copying one binary

Build:

cc -O2 unc.c -o unc

One C99 file with POSIX 2008, no dependencies, no build system needed.

Example:

through an SSH tunnel:

on the laptop: ssh -N -L 24242:127.0.0.1:24242 user@target_host
on the target: unc recv /data
on the laptop: unc send some_file

if you trust the network, drop the SSH tunnel and do this:

on the target: unc recv -addr 0.0.0.0 /data
on the laptop: unc send -addr target_host some_file

Features:

- Resume:
  - an interrupted transfer leaves NAME.part
  - running the same command again continues from the first chunk that differs
- Verified:
  - each 512 KiB chunk is checked with XXH3-64 before it is written
- Durable:
  - the file is fsynced and only then renamed to its final name
  - that name never holds a partial file
- Overwrite:
  - a file with the same name in DIRPATH is replaced when the content differs
- Metadata:
  - the permission bits (0777 at most) and the mtime in whole seconds are kept
  - owner, group, ACLs and extended attributes are not

Security:

- No encryption:
  - file contents and names cross the network in the clear
- No authentication:
  - anyone who can reach the receiver's port can write files into DIRPATH
  - names are limited to plain file names,
    with no /, .. or control characters, so nothing lands outside DIRPATH,
    but anything inside it can be overwritten
- The default is safe:
  - the receiver listens on 127.0.0.1 only
  - -addr 0.0.0.0 exposes it to the network, use it only on a trusted link
  - -loop keeps it exposed until you stop it
- Everywhere else, go through SSH, as in the example above
- The hash is not a signature:
  - XXH3 detects corruption, not tampering
  - anyone on the path can change data and hashes together

Limits:

- one file per connection
- sends regular files (a symlink to one is followed), anything else is refused
- names up to 250 bytes
- files up to about 2 TiB
- 60s timeout when the other side goes quiet, a very large file on a slow disk can hit
- both sides must run versions with the same protocol version
