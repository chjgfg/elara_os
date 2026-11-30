#ifndef ELARA_SHELL_CONTRACT_H
#define ELARA_SHELL_CONTRACT_H
#include <stddef.h>
/* repr(C) ABI of the single shared Rust parser, checked at both build sites. */
typedef struct { unsigned short start,len; } el_shell_word;
typedef struct { el_shell_word args[16]; unsigned char argc,append; el_shell_word input,output; } el_shell_command;
typedef struct { unsigned char arena[512]; el_shell_command commands[3]; unsigned char count,background; } el_shell_program;
_Static_assert(sizeof(el_shell_word)==4,"word ABI");
_Static_assert(sizeof(el_shell_command)==74,"command ABI");
_Static_assert(sizeof(el_shell_program)==736,"program ABI");
int elara_shell_parse(const unsigned char *input,size_t len,el_shell_program *output,unsigned common);
#endif
