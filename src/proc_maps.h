#ifndef PROC_MAPS_H
#define PROC_MAPS_H

#include "utils.h"
#include <fcntl.h>  
#include <elf.h>

FILE * get_process_proc_maps_file(pid_t pid);
int set_in_g_list_all_executable_files(pid_t pid);
int get_text_section_string_ptr(const char * filename);
int print_info_proc_mappings(pid_t pid);
uint64_t get_base_address(pid_t pid, const char * filename);
struct symbol_data * get_symbol_addr_and_size(char *symbol, pid_t pid, uint64_t addr);
char * get_current_filename(pid_t pid);

struct symbol_data
{
    uint64_t addr;
    char * name;
    Elf64_Xword size_section_symbol;
};

typedef struct _text_section_data
{
	uint8_t * text_section_instructions_string;
	size_t size_text_section;
	uint64_t addr;
} text_section_data;

extern text_section_data g_text_section_data;
extern char ** g_list_all_executable_files;
extern int g_counter_executable_files;

#endif
