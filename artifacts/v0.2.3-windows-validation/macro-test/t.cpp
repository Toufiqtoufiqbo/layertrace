#include <cstdio>
#define __builtin_function_start(fn) ((void*)0)
static int foo() { return 1; }
int main() {
  void* a = __builtin_function_start(foo);
  void* b = __builtin_function_start(bar_undefined);
  printf("%p %p\n", a, b);
  return 0;
}
