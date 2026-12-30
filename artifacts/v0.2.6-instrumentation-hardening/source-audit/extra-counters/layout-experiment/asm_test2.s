	.section libfuzzer_extra_counters,"w"
	.balign 1
	.globl USER_ASM
USER_ASM:
	.byte 0xA5
	.section .text,"x"
	.globl main
main:
	xor %eax, %eax
	ret
