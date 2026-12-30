Tests for unc

    zig build unit                         unit_check.c: every parser and filename_validate
                                           fuzzed directly, plus the resume model check.
                                           Cached: reruns only when unc.c or unit_check.c
                                           change; its output shows only on failure
    zig build unit -Dunit-force            run it anyway, with its output
    zig build e2e                          unc_test.zig: end-to-end tests; always runs
    zig build e2e -- -k resume             only tests whose name contains "resume"
    zig build e2e -- --keep                keep the temp directories
    zig build fuzz                         unc_fuzz.zig: fuzzing through the real
                                           sockets, 200 cases; always runs
    zig build fuzz -- --cases 5000 --seed 7
                                           longer, with another seed
    zig build fuzz -- -k receiver --seed S --case K
                                           reproduce one failure (printed on failure)
    zig build unit -Dtest-cc=clang         another C compiler for the sanitizer builds
    zig build bench                        unc_bench.zig: time 256 MiB transfers with an
                                           optimised unc (release flags)
    zig build bench -- 1024                the same with 1 GiB

Needs Zig 0.17 and a C compiler (cc). Zig's own C compiler has no
AddressSanitizer, so for unit, e2e and fuzz build.zig runs the system cc
(unc and unit_check, with build.zig's warning flags; warning flags cc does
not know are skipped via -Wno-unknown-warning-option). The Zig programs
(unc_test, unc_fuzz, unc_bench) and the optimised unc for bench are built
by zig.

Files
  common.zig    shared by unc_test and unc_fuzz: starting unc, temp
                directories, the hand-written client, fake receivers, the
                wire-format builders and the test runner. Processes and
                sockets go through libc, files through std.Io.Dir, hashes
                through std's XxHash3 (the same function as XXH3_64bits in
                xxhash.h).
  unc_bench.zig the benchmark: fresh transfer, identical resend (hash only),
                one byte changed, a second fresh file; prints MiB/s.
  unc_fuzz.zig  fuzzing through the real sockets: a real receiver gets valid
                sessions with 1 to 3 random changes (bit flips, wrong lengths,
                cut, dropped, inserted or swapped messages, noise); a real
                sender gets random replies from a fake receiver. Neither may
                crash, hang, trip a sanitizer, or write a file it should not.
  unc_test.zig  end-to-end tests: real receiver and sender, a hand-written
                client that speaks the wire format directly to send things the
                real sender never would, fake receivers that answer the real
                sender with hostile replies, interruptions (receiver
                killed, frames cut in half, repeated resumes), mode and
                modification time (kept, updated on an identical resend,
                setuid and friends refused), the flags in any order, no
                progress line when the output is not a terminal, and
                recv -loop: several transfers, bad peers in between, a
                killed sender resumed, 300 connections in a row.
  unit_check.c  includes ../unc.c with main renamed and checks the internal
                functions: fuzzes every deserializer and filename_validate, and
                model-checks the resume rule (30,000 random existing/wanted
                file pairs through open_and_hash: the resume index must be
                safe, minimal, and rebuild the file exactly).

Not covered: fsync and real durability (power loss), the 60 s timeouts,
files over about 2 TiB, a real network, and other operating systems than
the one running the tests.
