* rofk

Transfer files.

unc serve DIRPATH
unc push FILEPATH
unc pull FILEPATH

** build

cc -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -g

cc -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -O3

zig cc -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -std=c99 unc.c -o unc -O3 -s --target=x86_64-linux-musl
