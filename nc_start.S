/* Entry point for the tiny static MIPS TG582n nc helper. */
	.set noreorder
	.text
	.globl _start
	.type _start, @function
	.ent _start
_start:
	move	$a0, $sp
	addiu	$sp, $sp, -32
	jal	cstart
	nop
1:	b	1b
	nop
	.end _start
