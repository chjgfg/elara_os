ENTRY(_start)
SECTIONS {
  . = 0x100000;
  __load_start = .;
  .multiboot : { KEEP(*(.multiboot)) }
  .text ALIGN(4096) : { __text_start = .; *(.text.boot) *(.text .text.*) . = ALIGN(4096); __text_end = .; }
  .rodata ALIGN(4096) : { __rodata_start = .; *(.rodata .rodata.*) . = ALIGN(4096); __rodata_end = .; }
  .data ALIGN(4096) : { *(.data .data.*) *(.got .got.*) }
  __load_end = .;
  .bss ALIGN(4096) (NOLOAD) : { *(.bss .bss.*) *(COMMON) }
  __bss_end = ALIGN(4096);
  /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}
