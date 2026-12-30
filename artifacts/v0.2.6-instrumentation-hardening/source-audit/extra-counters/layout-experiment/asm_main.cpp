#include <cstdio>
#include <cstdint>
extern "C" uint8_t USER_ASM[];
extern "C" uint8_t __start_libfuzzer_extra_counters[];
extern "C" uint8_t __stop_libfuzzer_extra_counters[];
int main(){ printf("start=%p user=%p stop=%p diff=%lld\n",(void*)__start_libfuzzer_extra_counters,(void*)USER_ASM,(void*)__stop_libfuzzer_extra_counters,(long long)(__stop_libfuzzer_extra_counters-USER_ASM)); }
