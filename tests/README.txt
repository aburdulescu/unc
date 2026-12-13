Tests for unc

    python3 tests/unc_test.py            build unc (debug, ASan + UBSan) and run every test
    python3 tests/unc_test.py --unit     also run unit_check.c
    python3 tests/unc_test.py --no-sanitize   build with -O3 and no sanitizers instead
    python3 tests/unc_test.py -k resume  only tests whose name contains "resume"
    python3 tests/unc_test.py --unc ./unc --no-build test a binary you built yourself

Needs Python 3.8+ (standard library only) and a C compiler (CC, default cc).
The warning flags are read from the c_flags list in ../build.zig, so the
tests build unc with exactly the flags used for development. A warning flag
the local compiler does not know is dropped with a note (older clang lacks
-Wformat-signedness). Debug builds leave out -D_FORTIFY_SOURCE, which needs
optimisation, and add -g -fsanitize=undefined,address.

Files
  unc_test.py   end-to-end tests: real receiver and sender, plus a hand-written
                client that speaks the wire format directly to send things the
                real sender never would. Prints PASS/FAIL per test.
  unit_check.c  includes ../unc.c with main renamed and checks the internal
                functions: fuzzes every deserializer and filename_validate, and
                model-checks the resume rule (30,000 random existing/wanted
                file pairs through open_and_hash: the resume index must be
                safe, minimal, and rebuild the file exactly). Built with the
                same flags as unc.
  xxh3_shim.c   exposes XXH3_64bits from ../xxhash.h to the Python client so
                its chunk hashes match unc's.
  build/        compiler output; safe to delete, ignore it in git.

Not covered: the 2 TiB size ceiling (needs a huge file), fsync and
durability, the 60 s timeouts, and the receiver overwriting a complete old
file before the new data is safe.
