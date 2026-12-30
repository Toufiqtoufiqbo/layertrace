#include <cstdint>
#include <cstdio>
#include <cstring>
#include "HardenedExtraCountersValidation.h"
namespace fuzzer {
int ExtraCountersValidate(); const char *ExtraCountersError();
size_t ExtraCountersLogicalCount(); size_t ExtraCountersRegionCount();
const uint8_t *ExtraCountersRegionStart(size_t); size_t ExtraCountersRegionLength(size_t);
uintptr_t ExtraCountersPhysicalBegin(); uintptr_t ExtraCountersPhysicalEnd();
uint8_t *ExtraCountersBegin(); uint8_t *ExtraCountersEnd();
void ClearExtraCounters();
}
__attribute__((section(".data$__libfuzzer_extra_countaa0"), used, aligned(1)))
static uint8_t SENTINEL_BEFORE[16] = {0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5};
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[1] = {0x77};
__attribute__((section(".data$__libfuzzer_extra_countzzz_sentinel"), used, aligned(1)))
static uint8_t SENTINEL_AFTER[16] = {0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A};
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const fuzzer::v26::ExtraCounterRegionDesc DESC[1] = {{0,1}};
static bool intact(const uint8_t *p, uint8_t v){ for(int i=0;i<16;i++) if(p[i]!=v) return false; return true; }
int main(){
  int st=fuzzer::ExtraCountersValidate();
  uintptr_t pb=fuzzer::ExtraCountersPhysicalBegin(), pe=fuzzer::ExtraCountersPhysicalEnd();
  printf("status=%d (%s) logical=%zu regions=%zu physLen=%llu user_off=%llu begin_user=%lld before=%d after=%d\n",
    st,fuzzer::ExtraCountersError(),fuzzer::ExtraCountersLogicalCount(),fuzzer::ExtraCountersRegionCount(),
    (unsigned long long)(pe-pb),(unsigned long long)((uintptr_t)USER_COUNTERS - pb),
    (long long)((uint8_t*)USER_COUNTERS - fuzzer::ExtraCountersBegin()),
    intact(SENTINEL_BEFORE,0xA5), intact(SENTINEL_AFTER,0x5A));
  if (st==0 && fuzzer::ExtraCountersRegionCount()==1) {
    const uint8_t *rs=fuzzer::ExtraCountersRegionStart(0); size_t rl=fuzzer::ExtraCountersRegionLength(0);
    printf("region0_start_off=%lld region0_len=%zu\n",(long long)(rs - fuzzer::ExtraCountersBegin()),rl);
    uint8_t physical[64]; size_t plen=(size_t)(pe-pb); if(plen>sizeof(physical)) plen=sizeof(physical);
    memcpy(physical,(const void*)pb,plen);
    fuzzer::ClearExtraCounters();
    bool user_zero = (*reinterpret_cast<volatile uint8_t*>(USER_COUNTERS)==0);
    int padding_changed=0;
    for(size_t i=1;i<plen;i++) if(*reinterpret_cast<volatile uint8_t*>(pb+i) != physical[i]) padding_changed++;
    printf("after_clear user_zero=%d padding_changed=%d before=%d after=%d\n",user_zero,padding_changed,intact(SENTINEL_BEFORE,0xA5),intact(SENTINEL_AFTER,0x5A));
  } else {
    fuzzer::ClearExtraCounters();
    printf("clear_noop before=%d after=%d\n",intact(SENTINEL_BEFORE,0xA5),intact(SENTINEL_AFTER,0x5A));
  }
  return 0;
}

