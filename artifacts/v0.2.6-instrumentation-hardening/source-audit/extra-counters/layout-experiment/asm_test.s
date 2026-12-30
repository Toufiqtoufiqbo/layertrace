	.section libfuzzer_extra_counters,"w"
	.globl USER_ASM
USER_ASM:
	.byte 0xA5
	.byte 0x00
	.section .text,"x"
	.globl main
main:
	xor %eax, %eax
	ret
