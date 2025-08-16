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

int del_bp(uint64_t addr_bp_to_del)
{
	for (size_t i = 0; i < g_bp_counter; i++)
	{
		if (g_bp_list[i].addr == addr_bp_to_del)
		{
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
    return 1;
}

void set_enable_or_disable_bp(char is_enable_bp, struct bp_data bp)
{
	bp.is_enabled = is_enable_bp;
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

char set_int3_in_addr(pid_t pid, uint64_t hex_addr)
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
	return (char)data_from_addr;
}

int handle_bp(pid_t pid)
{
    struct user_regs_struct regs;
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
	for (size_t i = 0; i < g_bp_counter; i++)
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

	char data_from_addr = set_int3_in_addr(pid, addr);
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
	g_bp_list[g_bp_counter].is_enabled = 1;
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
            perror("strtoull failed");
            return STATUS_FAILURE;
        }
        if (end_ptr[0] != '\0')
        {
            return STATUS_FAILURE;
        }
    }
    else // Symbol
    {
        bp_address = get_symbol_addr(bp_user_input, pid);
    }

    if (bp_address == -1)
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