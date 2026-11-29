ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x40001000;
 .text : { *(.text .text.*) *(.rodata .rodata.*) } :text
 . = ALIGN(4096);
 .data : { *(.data .data.*) } :data
 .bss (NOLOAD) : { *(.bss .bss.*) } :data
 /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}
