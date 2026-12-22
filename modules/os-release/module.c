#include <stdio.h>

int main(void)
{
    /* Protocol v1 passes one bounded JSON observation and closes stdin. */
    unsigned char observation[1024];
    size_t length = fread(observation, 1, sizeof observation, stdin);
    if (ferror(stdin) || length == 0 || !feof(stdin)) {
        return 1;
    }

    if (fwrite(observation, 1, length, stdout) != length) {
        return 1;
    }
    return fflush(stdout) == EOF;
}
