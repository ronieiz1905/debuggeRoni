#include "bp.h"

static size_t g_bp_counter = 0;
struct bp_data * g_bp_list = NULL;

int single_step(pid_t pid)
{
	if (ptrace(PTRACE_SINGLESTEP, pid, 0, 0) == -1)
	{
		perror("PTRACE_SINGLESTEP failed");
        return STATUS_FAILURE;
	}
    int waitpid_status = 0;
    if (waitpid(pid, &waitpid_status, 0) == -1)
    {
        perror("waitpid failed");
        return STATUS_FAILURE;
    }
    return STATUS_SUCCESS;
}

int check_bp_exist(uint64_t addr)
{
	if(g_bp_list == NULL)
	{
		return 0;
	}

	for(size_t i = 0; i < g_bp_counter; i++)
	{
		if(g_bp_list[i].addr == addr)
		{
			return 1;
		}
	}
	return 0;
}

void del_all_bp(void)
{
    free(g_bp_list);
    g_bp_list = NULL;
    g_bp_counter = 0;
}

int del_bp(int bp_id, pid_t pid)
{
	for (size_t i = 0; i < g_bp_counter; i++)
	{
		if (g_bp_list[i].bp_id == bp_id)
		{
            if (restore_addr_data_bp(g_bp_list[i], pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
            if (bp_id == 0 && g_bp_counter == 1)
            {
                free(g_bp_list);
                g_bp_list = NULL;
                g_bp_counter = 0;
                break;
            }
			for (size_t j = i; j < g_bp_counter-1; j++)
			{
				g_bp_list[j].addr = g_bp_list[j+1].addr;
				g_bp_list[j].data = g_bp_list[j+1].data;
				g_bp_list[j].is_enabled = g_bp_list[j+1].is_enabled;
				g_bp_list[j].bp_id = g_bp_list[j+1].bp_id;
			}
			g_bp_counter--;
			g_bp_list = realloc(g_bp_list, sizeof(struct bp_data) * (g_bp_counter));
            if (g_bp_list == NULL)
            {
                perror("realloc failed");
                return STATUS_FAILURE;
            }
			return STATUS_SUCCESS;
		}
	}
    return STATUS_SUCCESS;
}

int set_enable_bp(size_t bp_id, pid_t pid)
{
    for (size_t i = 0; i < g_bp_counter; i++)
    {
        if (g_bp_list[i].bp_id == (int)bp_id)
        {
            set_enable_or_disable_bp(ENABLE, &g_bp_list[i]);
            if(set_int3_in_addr(pid, g_bp_list[i].addr) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
            break;
        }
    }
    return STATUS_SUCCESS;
    
}

int set_disable_bp(size_t bp_id, pid_t pid)
{
    for (size_t i = 0; i < g_bp_counter; i++)
    {
        if (g_bp_list[i].bp_id == (int)bp_id)
        {
            set_enable_or_disable_bp(DISABLE, &g_bp_list[i]);
            if(restore_addr_data_bp(g_bp_list[i], pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
            break;
        }
    }
    return STATUS_SUCCESS;
}

void set_enable_or_disable_bp(enum is_enable is_enable_bp, struct bp_data * bp)
{
	bp->is_enabled = is_enable_bp;
}

int restore_addr_data_bp(struct bp_data bp, pid_t pid)
{
    errno = 0;
	long data_from_addr = ptrace(PTRACE_PEEKTEXT, pid, (void*)bp.addr, NULL);
	if (data_from_addr == -1 && errno)
	{
		perror("PTRACE_PEEKTEXT failed");
		return STATUS_FAILURE;
	}
	data_from_addr = (data_from_addr & (~0xFF)) | bp.data;
	if (ptrace(PTRACE_POKETEXT, pid, (void*)bp.addr, data_from_addr) == -1)
	{
		perror("PTRACE_POKETEXT failed");
		return STATUS_FAILURE;
	}
	return STATUS_SUCCESS;
}

long set_int3_in_addr(pid_t pid, uint64_t hex_addr)
{
	errno = 0;
	long data_from_addr = ptrace(PTRACE_PEEKTEXT, pid, (void*)hex_addr, NULL);
	if (data_from_addr == -1 && errno)
	{
		perror("PTRACE_PEEKTEXT failed");
		return STATUS_FAILURE;
	}
	long create_int3 = (data_from_addr & (~0xFF)) | 0xCC;
	if (ptrace(PTRACE_POKETEXT, pid, (void*)hex_addr, (void*)(create_int3)) == -1)
	{
		perror("PTRACE_POEKTEXT failed");
		return STATUS_FAILURE;
	}
	return data_from_addr;
}

int handle_bp(pid_t pid)
{
    struct user_regs_struct regs = {};
	if (get_regs(pid, &regs) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
	regs.rip--;
    if (set_regs(pid, &regs) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
	size_t i = 0;
	for (i = 0; i < g_bp_counter; i++)
	{
		if (g_bp_list[i].addr == regs.rip) 
		{      
			if (restore_addr_data_bp(g_bp_list[i], pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
            break;
		}
	}
    if (i == g_bp_counter)
    {
        printf("Expected to reach Breakpoint but did not find any.\n");
        return STATUS_FAILURE;
    }
	printf("Reached Breakpoint %d at 0x%"PRIx64"\n", g_bp_list[i].bp_id, g_bp_list[i].addr);

	if (single_step(pid) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
    if (set_int3_in_addr(pid, g_bp_list[i].addr) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
    return STATUS_SUCCESS;
}

int create_bp(uint64_t addr, pid_t pid)
{
	if (check_bp_exist(addr) == 1)
	{
		return STATUS_SUCCESS;
	}

	char data_from_addr = (char) set_int3_in_addr(pid, addr);
    if (data_from_addr == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }

	if (g_bp_list == NULL)
	{
		g_bp_list = (struct bp_data *)malloc(sizeof(struct bp_data));
		if (g_bp_list == NULL)
		{
			perror("malloc failed");
			return STATUS_FAILURE;
		}
	}
	else
	{
		g_bp_list = realloc(g_bp_list, (g_bp_counter + 1) * sizeof(struct bp_data));
		if (g_bp_list == NULL)
		{
			perror("realloc failed");
			return STATUS_FAILURE;
		}
	}

	g_bp_list[g_bp_counter].addr = addr;
	g_bp_list[g_bp_counter].data = (unsigned char)data_from_addr;
	g_bp_list[g_bp_counter].is_enabled = ENABLE;
	g_bp_list[g_bp_counter].bp_id = g_bp_counter;
    
    printf("Breakpoint %d at 0x%"PRIx64"\n", g_bp_list[g_bp_counter].bp_id, g_bp_list[g_bp_counter].addr);
	g_bp_counter++;
	return STATUS_SUCCESS;    
}

int create_bp_cmd(pid_t pid, char * bp_cmd)
{
    uint64_t bp_address = -1;
    char * bp_user_input = &bp_cmd[2]; // Assume one space after 'b'
    if (bp_user_input[0] == '*') // Hex addr
    {
        char * end_ptr = NULL;
        errno = 0;
        bp_address = strtoull(&bp_user_input[1], &end_ptr, 16);
        if (errno)
        {
            perror("s   trtoull failed");
            return STATUS_FAILURE;
        }
        if (end_ptr[0] != '\0')
        {
            return STATUS_FAILURE;
        }
    }
    else // Symbol
    {
        struct symbol_data * symbol = get_symbol_addr_and_size(bp_user_input, pid, 0);
        if (symbol == NULL)
        {
            return STATUS_FAILURE;
        }
        bp_address = symbol->addr;
        free(symbol);
    }

    if (bp_address == (uint64_t)-1)
    {
        printf("Failed to get bp address\n");
        return STATUS_SUCCESS; // Didn't set bp but continue without exit
    }

    if (create_bp(bp_address, pid) == STATUS_FAILURE)
    {
        printf("error was create bp");
        return STATUS_FAILURE;
    }

    return STATUS_SUCCESS;
}

void print_i_b (void)
{
    if (g_bp_counter == 0)
    {
        printf("no breakpoints\n");
        return;
    }

    printf("Num\tEnb\tAddress\n");
    for (size_t i = 0; i < g_bp_counter; i++)
    {
        printf("%d\t%c\t%"PRIx64"\n", g_bp_list[i].bp_id, (g_bp_list[i].is_enabled == ENABLE ? 'y' : 'n'), g_bp_list[i].addr);
    }
}

int create_temp_bp(pid_t pid, uint64_t addr)
{
    long data_in_addr = set_int3_in_addr(pid, addr); 
    if (data_in_addr == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1)
    {
        return STATUS_FAILURE;
    }
    int waitpid_status = 0;
    if (waitpid(pid, &waitpid_status, 0) == -1)
    {
        perror("waitpid failed");
        return STATUS_FAILURE;
    }

    if (WIFSTOPPED(waitpid_status) && WSTOPSIG(waitpid_status) == SIGTRAP)
    {
        struct user_regs_struct regs = {};
        if (get_regs(pid, &regs) == STATUS_FAILURE)
        {
            return STATUS_FAILURE;
        }
        regs.rip--;
        if (set_regs(pid, &regs) == STATUS_FAILURE)
        {
            return STATUS_FAILURE;
        }
        if (ptrace(PTRACE_POKETEXT, pid, (void*)addr, data_in_addr) == -1)
        {
            perror("PTRACE_POKETEXT");
            return STATUS_FAILURE;
        }   
    }
    return STATUS_SUCCESS;
}

int next_instruction(pid_t pid)
{
    struct user_regs_struct regs = {};
    if (get_regs(pid, &regs) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
    errno = 0;
    uint8_t buffer_code[15];
	long data_from_addr = (long)ptrace(PTRACE_PEEKTEXT, pid, (void*)regs.rip, NULL);
	if (data_from_addr == -1 && errno)
	{
		perror("PTRACE_PEEKTEXT failed");
		return STATUS_FAILURE;
	}
    memcpy(buffer_code, &data_from_addr, 8);
    data_from_addr = (long)ptrace(PTRACE_PEEKTEXT, pid, (void*)regs.rip, NULL);
	if (data_from_addr == -1 && errno)
	{
		perror("PTRACE_PEEKTEXT failed");
		return STATUS_FAILURE;
	}
    memcpy(&buffer_code[8], &data_from_addr, 7);
    
    csh handle;
	cs_insn *disas_instruction;
    int status = STATUS_FAILURE;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
    {
        return STATUS_FAILURE;
    }
    size_t ins_read = cs_disasm(handle, buffer_code, sizeof(buffer_code), regs.rip, 0, &disas_instruction);
    if (ins_read > 0)
    {
        if (memcmp(disas_instruction[0].mnemonic, "call", sizeof("call")) == 0)
        {
            if (create_temp_bp(pid, regs.rip + disas_instruction[0].size) == STATUS_FAILURE)
            {
                status = STATUS_FAILURE;
                goto clean_up;
            }
            status = STATUS_SUCCESS;
            goto clean_up;
        }
        else
        {
            if (single_step(pid) == STATUS_FAILURE)
            {
                status = STATUS_FAILURE;
                goto clean_up;
            }
            status = STATUS_SUCCESS;
            goto clean_up;
        }
    }
    else
    {
        return STATUS_FAILURE;
    }  
clean_up:
    cs_close(&handle);
    return status;
}