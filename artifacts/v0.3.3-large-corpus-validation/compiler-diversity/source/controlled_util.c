/*
 * LayerTrace V0.3.3 controlled compiler-diversity test fixture.
 *
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 LayerTrace validation authors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <stddef.h>

unsigned int lt_checksum(const unsigned char *data, size_t len) {
    unsigned int hash = 2166136261u;
    size_t i;
    for (i = 0; i < len; ++i) {
        hash ^= (unsigned int)data[i];
        hash *= 16777619u;
    }
    return hash;
}

void lt_transform(unsigned char *buf, size_t len, unsigned int seed) {
    size_t i;
    unsigned int state = seed ? seed : 0x9e3779b9u;
    for (i = 0; i < len; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buf[i] = (unsigned char)((buf[i] ^ (state & 0xffu)) + (unsigned char)(i & 0x1fu));
    }
}

int lt_compare(const unsigned char *a, const unsigned char *b, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        if (a[i] != b[i]) {
            return (int)a[i] - (int)b[i];
        }
    }
    return 0;
}

unsigned int lt_sort_sum(unsigned int *values, size_t count) {
    size_t i;
    size_t j;
    unsigned int total = 0;
    for (i = 0; i < count; ++i) {
        for (j = i + 1; j < count; ++j) {
            if (values[j] < values[i]) {
                unsigned int tmp = values[i];
                values[i] = values[j];
                values[j] = tmp;
            }
        }
    }
    for (i = 0; i < count; ++i) {
        if ((i & 1u) == 0) {
            total ^= values[i];
        } else {
            total = total + values[i] * 31u;
        }
    }
    return total;
}
