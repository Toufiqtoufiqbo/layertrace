/* LayerTrace V0.3.1 controlled evaluation source (CC0-1.0). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static unsigned long mix(unsigned long x) {
    x ^= x >> 13;
    x *= 0x5bd1e995UL;
    x ^= x >> 15;
    return x;
}

static int hash_text(const char *text) {
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < strlen(text); i++) {
        h ^= (unsigned char)text[i];
        h *= 1099511628211UL;
        h = mix(h);
    }
    return (int)(h & 0x7fffffffUL);
}

int main(int argc, char **argv) {
    const char *defaults[] = {"alpha", "beta", "gamma", "delta", "epsilon"};
    int total = 0;
    if (argc > 1) {
        for (int i = 1; i < argc; i++) total += hash_text(argv[i]);
    } else {
        for (int i = 0; i < 5; i++) total += hash_text(defaults[i]);
    }
    printf("controlled-eval checksum=%d items=%d\n", total, argc > 1 ? argc - 1 : 5);
    return total & 0x7f;
}
