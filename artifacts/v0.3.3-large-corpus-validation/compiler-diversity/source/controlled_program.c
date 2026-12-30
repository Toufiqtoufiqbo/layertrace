/*
 * LayerTrace V0.3.3 controlled compiler-diversity test fixture.
 *
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 LayerTrace validation authors
 * Licensed under the MIT License; see LICENSE-MIT.txt in this directory.
 *
 * This is project-authored source used only to build controlled binary
 * variants for structural-similarity evaluation. Built executables are never
 * executed by the validation harness.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef VARIANT_NAME
#define VARIANT_NAME controlled_unlabeled
#endif
#define LT_STRINGIFY_INNER(value) #value
#define LT_STRINGIFY(value) LT_STRINGIFY_INNER(value)

unsigned int lt_checksum(const unsigned char *data, size_t len);
void lt_transform(unsigned char *buf, size_t len, unsigned int seed);
int lt_compare(const unsigned char *a, const unsigned char *b, size_t len);
unsigned int lt_sort_sum(unsigned int *values, size_t count);

static const char *const LT_VARIANT_LABEL = LT_STRINGIFY(VARIANT_NAME);

static unsigned int lt_fibonacci(unsigned int n) {
    unsigned int a = 0;
    unsigned int b = 1;
    unsigned int i;
    for (i = 0; i < n; ++i) {
        unsigned int next = a + b;
        a = b;
        b = next;
    }
    return a;
}

static unsigned int lt_gcd(unsigned int a, unsigned int b) {
    while (b != 0) {
        unsigned int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static int lt_bsearch_local(const unsigned int *values, size_t count, unsigned int needle) {
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (values[mid] == needle) {
            return (int)mid;
        }
        if (values[mid] < needle) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return -1;
}

static const char *lt_known_tokens[] = {
    "layertrace", "controlled", "origin", "variant", "section",
    "import", "symbol", "coverage", "candidate", "structural",
    "similarity", "validation", "compiler", "linker", "fixture"
};

static unsigned int lt_mix_strings(const char *first, const char *second) {
    size_t first_len = strlen(first);
    size_t second_len = strlen(second);
    unsigned int acc = 0x811c9dc5u;
    size_t i;
    for (i = 0; i < first_len; ++i) {
        acc ^= (unsigned int)(unsigned char)first[i];
        acc *= 16777619u;
    }
    for (i = 0; i < second_len; ++i) {
        acc ^= (unsigned int)(unsigned char)second[second_len - 1 - i];
        acc *= 2246822519u;
    }
    return acc;
}

static int lt_report(int argc, char **argv) {
    unsigned char buffer[512];
    unsigned int numbers[64];
    unsigned int checksum;
    unsigned int sorted_sum;
    unsigned int fib;
    unsigned int common;
    unsigned int mixed;
    int found;
    size_t i;
    const char *requested = argc > 1 ? argv[1] : "summary";

    for (i = 0; i < sizeof(buffer); ++i) {
        buffer[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    }
    lt_transform(buffer, sizeof(buffer), 0x51ed270bu);
    checksum = lt_checksum(buffer, sizeof(buffer));

    for (i = 0; i < 64; ++i) {
        numbers[i] = (unsigned int)((i * 73u + 19u) % 97u);
    }
    sorted_sum = lt_sort_sum(numbers, 64);
    fib = lt_fibonacci(24);
    common = lt_gcd(46368u, 28657u);
    mixed = lt_mix_strings(LT_VARIANT_LABEL, lt_known_tokens[checksum % 15u]);
    found = lt_bsearch_local(numbers, 64, numbers[7]);

    printf("label=%s\n", LT_VARIANT_LABEL);
    printf("request=%s\n", requested);
    printf("checksum=%08x sorted_sum=%08x fib=%u gcd=%u mixed=%08x found=%d\n",
           checksum, sorted_sum, fib, common, mixed, found);
    if (argc > 2 && strcmp(argv[2], "--detail") == 0) {
        unsigned int total = 0;
        for (i = 0; i < sizeof(buffer); ++i) {
            total += (unsigned int)buffer[i];
        }
        printf("detail_total=%u compare=%d\n", total,
               lt_compare(buffer, buffer, sizeof(buffer)));
        printf("tokens:");
        for (i = 0; i < sizeof(lt_known_tokens) / sizeof(lt_known_tokens[0]); ++i) {
            printf(" %s", lt_known_tokens[i]);
        }
        printf("\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    return lt_report(argc, argv);
}
