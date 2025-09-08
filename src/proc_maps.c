#include "proc_maps.h"

int g_counter_executable_files = 0;
char ** g_list_all_executable_files = NULL;
text_section_data g_text_section_data = {};

FILE * get_process_proc_maps_file(pid_t pid)
{
	char maps_path[64];
	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);

	FILE * proc_maps_file = fopen(maps_path, "r");
	if (proc_maps_file == NULL)
    {
		perror("fopen failed");
        return NULL;
	}
	return proc_maps_file;
}

// Get filename of current rip
char * get_current_filename(pid_t pid)
{
    char line[512];
    char* filename_return = NULL;
	FILE * fp = get_process_proc_maps_file(pid);
    if (fp == NULL)
    {
        return NULL;
    }

	while (fgets(line, sizeof(line), fp)) {
		uint64_t start, end;
		char permission[5], dev[6], file_name_in_line[256];
		unsigned long offset, inode;
		int num_fields = sscanf(line, "%lx-%lx %4s %lx %5s %lu %255s", 
							&start, &end, permission, &offset, dev, &inode, file_name_in_line);
        
        struct user_regs_struct regs = {};
        if (get_regs(pid, &regs) == STATUS_FAILURE)
        {
            goto cleanup;
        }
		if (num_fields == 7 && (regs.rip >= start && regs.rip < end)) 
		{
            filename_return = (char *)malloc(strlen(file_name_in_line) + 1);
            strcpy(filename_return, file_name_in_line);
            break;            				
		}
	}
cleanup:
	fclose(fp);
	return filename_return;
}

int set_in_g_list_all_executable_files(pid_t pid)
{
    g_counter_executable_files = 0;
	char line[512];
	FILE * proc_maps_file = get_process_proc_maps_file(pid);
    if (proc_maps_file == NULL)
    {
        return STATUS_FAILURE;
    }
    int status_to_return = STATUS_FAILURE;
	while (fgets(line, sizeof(line), proc_maps_file)) {
		uint64_t start_addr, end_addr;

		char permissions[5], dev[6], file_name[256];
		unsigned long offset, inode;

		int fields = sscanf(line, "%lx-%lx %4s %lx %5s %lu %255s", 
							&start_addr, &end_addr, permissions, &offset, dev, &inode, file_name);

		if (fields == 7 && permissions[2] == 'x' && file_name[0] != '[')
		{
			if (g_list_all_executable_files == NULL)
			{
				g_list_all_executable_files = (char **)malloc(sizeof(char*));
                if (g_list_all_executable_files == NULL)
                {
                    perror("malloc failed");
                    goto end_function;
                }
				g_list_all_executable_files[0] = (char * )malloc(strlen(file_name) + 1);
                if (g_list_all_executable_files[0] == NULL)
                {
                    perror("malloc failed");
                    goto end_function;
                }
				strncpy(g_list_all_executable_files[0], file_name, strlen(file_name) + 1);
				g_counter_executable_files++;
			}
			else
			{
				g_list_all_executable_files = (char**)realloc(g_list_all_executable_files, sizeof(char * ) * (g_counter_executable_files + 1));
                if (g_list_all_executable_files == NULL)
                {
                    perror("realloc failed");
                    goto end_function;
                }
				g_list_all_executable_files[g_counter_executable_files] = malloc(strlen(file_name) + 1);
                if (g_list_all_executable_files[g_counter_executable_files] == NULL)
                {
                    perror("malloc failed");
                    goto end_function;
                }
				strncpy(g_list_all_executable_files[g_counter_executable_files], file_name, strlen(file_name) + 1);
                g_counter_executable_files++;
			}

		}
	}
    status_to_return = STATUS_SUCCESS;
end_function:
    fclose(proc_maps_file);
    return status_to_return;
}

// Done - still not did test() on 
int get_text_section_string_ptr(const char * filename)
{
	int fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open ELF");
		return STATUS_FAILURE;
	}

	Elf64_Ehdr file_elf_header;
	if (read(fd, &file_elf_header, sizeof(file_elf_header)) != sizeof(file_elf_header)) {
		perror("read ELF header failed");
		close(fd);
		return STATUS_FAILURE;
	}

	// Read section headers
	Elf64_Shdr * section_headers = malloc(file_elf_header.e_shentsize * file_elf_header.e_shnum);
    if (section_headers == NULL)
    {
        perror("malloc failed");
        close(fd);
        return STATUS_FAILURE;
    }
	if (lseek(fd, file_elf_header.e_shoff, SEEK_SET) == -1)
    {
        perror("lseek failed");
        close(fd);
        free(section_headers);
		return STATUS_FAILURE;
    }
	if (read(fd, section_headers, file_elf_header.e_shentsize * file_elf_header.e_shnum) == -1)
    {
        perror("read failed");
        close(fd);
        free(section_headers);
		return STATUS_FAILURE;
    }

	// Read section names
	char *section_header_string_table = malloc(section_headers[file_elf_header.e_shstrndx].sh_size);
    if (section_header_string_table == NULL)
    {
        perror("malloc failed");
        close(fd);
        free(section_headers);
		return STATUS_FAILURE;
    }

    if (lseek(fd, section_headers[file_elf_header.e_shstrndx].sh_offset, SEEK_SET) == -1)
    {
        perror("lseek failed");
        close(fd);
        free(section_headers);
        free(section_header_string_table);
		return STATUS_FAILURE;
    }

	if (read(fd, section_header_string_table, section_headers[file_elf_header.e_shstrndx].sh_size) == -1)
    {
        perror("read failed");
        close(fd);
        free(section_headers);
        free(section_header_string_table);
		return STATUS_FAILURE;
    }

    for (int i = 0; i < file_elf_header.e_shnum; i++) {
		if (section_headers[i].sh_type == SHT_PROGBITS) {
			if (!strcmp(".text", section_header_string_table+section_headers[i].sh_name))
			{
				g_text_section_data.size_text_section = section_headers[i].sh_size;
				g_text_section_data.addr = section_headers[i].sh_addr;
				g_text_section_data.text_section_instructions_string = (uint8_t*)malloc(g_text_section_data.size_text_section);
				if (g_text_section_data.text_section_instructions_string == NULL)
				{
					perror("malloc failed");
					close(fd);
                    free(section_headers);
                    free(section_header_string_table);
                    return STATUS_FAILURE;
				}
				if (lseek(fd, section_headers[i].sh_offset, SEEK_SET) == -1)
                {
                    perror("lseek failed");
					close(fd);
                    free(section_headers);
                    free(section_header_string_table);
                    free(g_text_section_data.text_section_instructions_string);
                    return STATUS_FAILURE;
                }
				if (read(fd, g_text_section_data.text_section_instructions_string, section_headers[i].sh_size) == -1)
                {
                    perror("read failed");
					close(fd);
                    free(section_headers);
                    free(section_header_string_table);
                    free(g_text_section_data.text_section_instructions_string);
                    return STATUS_FAILURE;
                }
				break;
			}
		}
	}
	free(section_headers);
	free(section_header_string_table);
	close(fd);
	return STATUS_SUCCESS;
}

int print_info_proc_mappings(pid_t pid)
{
	FILE * fp = get_process_proc_maps_file(pid);
    if (fp == NULL)
    {
        return STATUS_FAILURE;
    }
	char line[512];
	while(fgets(line, sizeof(line), fp))
	{
		printf("%s\n", line);
    }
    fclose(fp);
    return STATUS_SUCCESS;
}

uint64_t get_base_address(pid_t pid, const char * filename) {
	char line[512];
	uint64_t addr_return = 0;
	FILE * fp = get_process_proc_maps_file(pid);
    if (fp == NULL)
    {
        return 0;
    }
	while (fgets(line, sizeof(line), fp)) {
		uint64_t start, end;
		char permission[5], dev[6], file_name_in_line[256];
		unsigned long offset, inode;
		int num_fields = sscanf(line, "%lx-%lx %4s %lx %5s %lu %255s", 
							&start, &end, permission, &offset, dev, &inode, file_name_in_line);
		if (num_fields == 7 && strstr(file_name_in_line, filename) != NULL) 
		{			
			addr_return = start;
			break;			
		}
	}
	fclose(fp);
	return addr_return;
}

//the caller must free the returned value. return null on error
struct symbol_data * get_symbol_addr_and_size(char * symbol, pid_t pid, uint64_t addr)
{
    if (set_in_g_list_all_executable_files(pid) == STATUS_FAILURE)
    {
        return NULL;
    }
    char * section_header_string_table;
    Elf64_Shdr * section_headers;
    struct symbol_data * symbol_data = (struct symbol_data *)malloc(sizeof(struct symbol_data));
    
    if (symbol_data == NULL)
    {
        return NULL;
    }

    int fd = 0;
	for (int i = 0; i < g_counter_executable_files; i++)
	{
		char * filename = g_list_all_executable_files[i];        
		fd = open(filename, O_RDONLY);
		if (fd < 0)
		{
			perror("open ELF");
			return NULL;
		}

		Elf64_Ehdr file_elf_header;
		if (read(fd, &file_elf_header, sizeof(file_elf_header)) != sizeof(file_elf_header))
		{
			perror("read ELF header failed");
            goto failure;
		}        

		// Read section headers
		section_headers = malloc(file_elf_header.e_shentsize * file_elf_header.e_shnum);
        if(section_headers == NULL)
        {
            perror("malloc failed");
            goto failure;

        }
		if (lseek(fd, file_elf_header.e_shoff, SEEK_SET) == -1)
        {
            perror("lseek failed");
            free(section_headers);
            goto failure;
        }
		if (read(fd, section_headers, file_elf_header.e_shentsize * file_elf_header.e_shnum) == -1)
        {
            perror("read failes");
            free(section_headers);
            goto failure;
        }

		// Read section names
		section_header_string_table = malloc(section_headers[file_elf_header.e_shstrndx].sh_size);
        if (section_header_string_table == NULL)
        {
            perror("malloc failed");
            free(section_headers);
            goto failure;
        }
		if (lseek(fd, section_headers[file_elf_header.e_shstrndx].sh_offset, SEEK_SET) == -1)
        {
            perror("lseek failed");
            free(section_headers);
            free(section_header_string_table);
            goto failure;
        }
		if (read(fd, section_header_string_table, section_headers[file_elf_header.e_shstrndx].sh_size) == -1)
        {
            perror("read failed");
            free(section_headers);
            free(section_header_string_table);
            goto failure;
        }

		// Search for symbol tables (.symtab and .dynsym)

		for (int t = 0; t < file_elf_header.e_shnum; t++) {
			if (section_headers[t].sh_type == SHT_SYMTAB || section_headers[t].sh_type == SHT_DYNSYM ) {
				Elf64_Shdr strtab_hdr = section_headers[section_headers[t].sh_link]; // linked string table

				char * strtab = malloc(strtab_hdr.sh_size);
                if (strtab == NULL)
                {
                    perror("malloc failed");
                    free(section_headers);
                    free(section_header_string_table);
                    goto failure;
                }
				if (lseek(fd, strtab_hdr.sh_offset, SEEK_SET) == -1)
                {
                    perror("lseek failed");
                    free(section_headers);
                    free(section_header_string_table);
                    goto failure;
                }
				if (read(fd, strtab, strtab_hdr.sh_size) == -1)
                {
                    perror("read failed");
                    free(section_headers);
                    free(section_header_string_table);
                    goto failure;
                }

				int number_of_symbols = section_headers[t].sh_size / sizeof(Elf64_Sym);

				Elf64_Sym * syms = malloc(section_headers[t].sh_size);
                if (syms == NULL)
                {
                    perror("malloc failed");
                    free(section_headers);
                    free(section_header_string_table);
                    goto failure;
                }
				if (lseek(fd, section_headers[t].sh_offset, SEEK_SET) == -1)
                {
                    perror("lseek failed");
                    free(section_headers);
                    free(section_header_string_table);
                    free(syms);
                    goto failure;
                }
				if (read(fd, syms, section_headers[t].sh_size) == -1)
                {
                    perror("read failed");
                    free(section_headers);
                    free(section_header_string_table);
                    free(syms);
                    goto failure;
                }
				for (int j = 0; j < number_of_symbols; j++) {
                    // printf("%s\n", strtab + syms[j].st_name);
                    if (symbol != NULL)
                    {
                        if ((strcmp(strtab + syms[j].st_name, symbol) == 0) && syms[j].st_shndx != SHN_UNDEF) {
                            symbol_data->addr = syms[j].st_value; // This is the virtual address offset (RVA)
                            symbol_data->size_section_symbol = syms[j].st_size;
                            if (file_elf_header.e_type == ET_DYN)
                            {
                                uint64_t base_addr = get_base_address(pid, filename);
                                if (base_addr == 0)
                                {
                                    return NULL;
                                }
                                symbol_data->addr = symbol_data->addr + base_addr;
                            }
                            free(strtab);
                            free(syms);
                            free(section_headers);
                            free(section_header_string_table);
                            close(fd);
                            return symbol_data;
                        }
                    }
                    else
                    {
                        uint64_t runtime_addr = (file_elf_header.e_type == ET_DYN) ? get_base_address(pid, filename) + syms[j].st_value : syms[j].st_value;

                        printf("the name of the section is %s and its addr is %"PRIX64" untill %"PRIx64"\n", strtab + syms[j].st_name, runtime_addr, runtime_addr + syms[j].st_size);
                        if (addr >= runtime_addr && addr < (runtime_addr + syms[j].st_size))
                        {
                            symbol_data->addr = runtime_addr;
                            symbol_data->size_section_symbol = syms[j].st_size;
                            symbol_data->name = malloc(strlen(strtab + syms[j].st_name));
                            if (symbol_data->name == NULL)
                            {
                                perror("malloc failed");
                                free(section_headers);
                                free(section_header_string_table);
                                free(syms);
                                goto failure;
                            }
                            strcpy(symbol_data->name, strtab + syms[j].st_name);
                            free(strtab);
                            free(syms);
                            free(section_headers);
                            free(section_header_string_table);
                            close(fd);
                            return symbol_data;
                        }
                    }
				}
				free(strtab);
				free(syms);
			}
		}
	}
    free(section_headers);
	free(section_header_string_table);
failure:
    for (int i = 0; i < g_counter_executable_files; i++)
    {
        free(g_list_all_executable_files[i]);
    }
    free(symbol_data);
    g_counter_executable_files = 0;
    g_list_all_executable_files = NULL;
	close(fd);
	return NULL;
}