/* Simple standalone driver for the V0.2.5 GCC gcov reference logic.
 * Usage: reference_driver.exe <input-file>
 * No libFuzzer, no Rust, no production crates. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

uint32_t reference_run(const uint8_t *data, size_t len);

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        fprintf(stderr, "cannot open %s\n", argv[1]);
        return 3;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 4;
    }
    long size = ftell(f);
    if (size < 0) {
        fclose(f);
        return 5;
    }
    rewind(f);
    uint8_t *buf = NULL;
    if (size > 0) {
        buf = (uint8_t *)malloc((size_t)size);
        if (!buf) {
            fclose(f);
            return 6;
        }
        size_t got = fread(buf, 1, (size_t)size, f);
        if (got != (size_t)size) {
            free(buf);
            fclose(f);
            return 7;
        }
    }
    uint32_t result = reference_run(buf, (size_t)size);
    free(buf);
    fclose(f);
    printf("result=%u size=%ld\n", (unsigned)result, size);
    return 0;
}
