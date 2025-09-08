#include "utils.h"
#include "bp.h"
#include "proc_maps.h"

int print_all_regs(pid_t pid)
{
    struct user_regs_struct regs = {};
    if (get_regs(pid, &regs) == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }
    printf("rbx\t%"PRIx64"\n", (uint64_t)regs.rbx);
    printf("rax\t%"PRIx64"\n", (uint64_t)regs.rax);
    printf("rcx\t%"PRIx64"\n", (uint64_t)regs.rcx);
    printf("rdx\t%"PRIx64"\n", (uint64_t)regs.rdx);
    printf("rsi\t%"PRIx64"\n", (uint64_t)regs.rsi);
    printf("rdi\t%"PRIx64"\n", (uint64_t)regs.rdi);
    printf("rbp\t%"PRIx64"\n", (uint64_t)regs.rbp);
    printf("r8\t%"PRIx64"\n",  (uint64_t)regs.r8);
    printf("r9\t%"PRIx64"\n",  (uint64_t)regs.r9);
    printf("r10\t%"PRIx64"\n", (uint64_t)regs.r10);
    printf("r11\t%"PRIx64"\n", (uint64_t)regs.r11);
    printf("r12\t%"PRIx64"\n", (uint64_t)regs.r12);
    printf("r13\t%"PRIx64"\n", (uint64_t)regs.r13);
    printf("r14\t%"PRIx64"\n", (uint64_t)regs.r14);
    printf("r15\t%"PRIx64"\n", (uint64_t)regs.r15);
    printf("rip\t%"PRIx64"\n", (uint64_t)regs.rip);
    printf("eflags\t%"PRIx64"\n", (uint64_t)regs.eflags);
    printf("cs\t%"PRIx64"\n", (uint64_t)regs.cs);
    printf("ss\t%"PRIx64"\n", (uint64_t)regs.ss);
    printf("ds\t%"PRIx64"\n", (uint64_t)regs.ds);
    printf("es\t%"PRIx64"\n", (uint64_t)regs.es);
    printf("fs\t%"PRIx64"\n", (uint64_t)regs.fs);
    printf("gs\t%"PRIx64"\n", (uint64_t)regs.gs);
    printf("fs_base\t%"PRIx64"\n", (uint64_t)regs.fs_base);
    printf("gs_base\t%"PRIx64"\n", (uint64_t)regs.gs_base);
    return STATUS_SUCCESS;
}

pid_t debug_new_process(char* debugee_cmdline[]){
	pid_t pid = fork();
	if (pid == 0)
	{
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1)
		{
			perror("ptrace TRACEME failed");
			return STATUS_FAILURE;
		}
		execvp(debugee_cmdline[0], &debugee_cmdline[0]);
        return STATUS_FAILURE; // If we are here, execvp failed
	}
	else if (pid == -1)
	{
		perror("fork failed");
        return STATUS_FAILURE;
	}
    else
    {
        int waitpid_status = -1;
        if (waitpid(pid, &waitpid_status, 0) == -1)
        {
            perror("waitpid failed");
            return STATUS_FAILURE;
        }
        if (WIFEXITED(waitpid_status) || WIFSIGNALED(waitpid_status))
        {
            printf("Terminated\n");
            return STATUS_FAILURE;
        }
    }
	return pid;
}

void print_help (void)
{
    printf("commands menu:\n\tr for run\n\tc for continue\n\tnexti for next instruction\n\tsi for single step\n\tb for breakpoint\n\tinfo proc mappings\n\ti r for info registers\n\tdisas for disassembly\n\tq and quit\n");
}

int continue_and_handle_bp(pid_t pid)
{
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1)
    {
        perror("PTRACE_CONT failed");
        return STATUS_FAILURE;
    }
    int waitpid_status = 0;
    if (waitpid(pid, &waitpid_status, 0) == -1)
    {
        perror("waitpid failed");
        return STATUS_FAILURE;
    }
    if (WIFEXITED(waitpid_status) || WIFSIGNALED(waitpid_status))
    {
        printf("Child was terminated\n");
        return STATUS_SUCCESS;
    }
    if (WIFSTOPPED(waitpid_status) && WSTOPSIG(waitpid_status) == SIGTRAP)
    {
        if (handle_bp(pid) == STATUS_FAILURE)
        {
            return STATUS_FAILURE;
        }
    }
    return STATUS_SUCCESS;
}

int disassembly_capstone(pid_t pid){
	csh handle;
	cs_insn *disas_instruction;
    int status = STATUS_FAILURE;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
    {
        return STATUS_FAILURE;
    }

    char * filename = get_current_filename(pid);
    printf("\nthe file name is %s\n\n", filename);
    if (filename == NULL)
    {
        return STATUS_FAILURE;
    }
    uint64_t base_addr = get_base_address(pid, filename);
    if (base_addr == 0)
    {
        goto cleanup;
    }

    if (get_text_section_string_ptr(filename) == STATUS_FAILURE)
    {
        goto cleanup;
    }

	size_t num_instructions_read = cs_disasm(handle, g_text_section_data.text_section_instructions_string,
											g_text_section_data.size_text_section, base_addr + g_text_section_data.addr, 0, &disas_instruction);
	if (num_instructions_read > 0)
	{
        struct user_regs_struct regs = {};
        if (get_regs(pid, &regs) == -1)
        {
            goto cleanup;
        }
        struct symbol_data * symbol = get_symbol_addr_and_size(NULL, pid, regs.rip);
        if (symbol == NULL)
        {
            return STATUS_FAILURE;
        }
        printf("0x%"PRIx64"\n", symbol->addr + symbol->size_section_symbol);
		for (size_t j = 0; j < num_instructions_read; j++) 
		{
            if (disas_instruction[j].address >= regs.rip && disas_instruction[j].address < (symbol->addr + symbol->size_section_symbol))
            {
			    printf("0x%"PRIx64":\t%s\t\t%s\n", disas_instruction[j].address, disas_instruction[j].mnemonic, disas_instruction[j].op_str);
            }
		}
        free(symbol->name);
        free(symbol);
		cs_free(disas_instruction, num_instructions_read);
	}
	else
	{
		printf("ERROR: Failed to disassemble given code!\n");
		goto cleanup;
	}
    status = STATUS_SUCCESS;

cleanup:
	cs_close(&handle);
    if (g_text_section_data.text_section_instructions_string)
    {
        free(g_text_section_data.text_section_instructions_string);
    }
    if (filename)
    {
        free(filename);
    }
	return status;
}

int handle_user(pid_t pid)
{
	char user_input[100];
    printf("write 'help' for see more information\n");
	while(1)
	{   
        printf("(DBR): ");
		if (fgets(user_input, sizeof(user_input), stdin) == NULL)
		{
			perror("fgets failed");
			return STATUS_FAILURE;
		}
        user_input[strcspn(user_input, "\n")] = '\0';
		if (strcmp(user_input, "c") == 0 || strcmp(user_input, "r") == 0)
		{
            if (continue_and_handle_bp(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
		}
        else if (strcmp(user_input, "nexti") == 0)
        {
            if (next_instruction(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
        }
        else if (strncmp(user_input, "enable ", strlen("enable ")) == 0)
        {
            errno = 0;
            size_t bp_id_input = (size_t) strtol(&user_input[strlen("enable ")], NULL, 10);
            if (errno != 0)
            {
                return STATUS_FAILURE;
            }
            if (set_enable_bp(bp_id_input, pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
        }
        else if (strncmp(user_input, "disable ", strlen("disable ")) == 0)
        {
            errno = 0;
            size_t bp_id_input = (size_t) strtol(&user_input[strlen("disable ")], NULL, 10);
            if (errno != 0)
            {
                return STATUS_FAILURE;
            }
            if(set_disable_bp(bp_id_input, pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }

        }
        else if (strcmp(user_input, "i b") == 0)
        {
            print_i_b();
        }
        else if (strcmp(user_input, "help") == 0)
        {
            print_help();
        }
        else if (strcmp(user_input, "del") == 0)
        {
            del_all_bp();
        }
        else if(strncmp(user_input, "del ", strlen("del ")) == 0)
        {
            errno = 0;
            int bp_id_input = (int) strtol(&user_input[strlen("del ")], NULL, 10);
            if (errno != 0)
            {
                return STATUS_FAILURE;
            }
            if (del_bp(bp_id_input, pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
        }
		else if (strcmp(user_input, "info proc mappings") == 0)
		{
            if (print_info_proc_mappings(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
		}
		else if (strcmp(user_input, "si") == 0)
		{
			if (single_step(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
             struct user_regs_struct regs = {};
            if (get_regs(pid, &regs) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
            printf("In address 0x%llx\n", regs.rip);
		}
		else if (user_input[0] == 'b' && user_input[1] == ' ')
		{
            if (create_bp_cmd(pid, user_input) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
		}
        else if (strcmp(user_input, "i r") == 0)
        {
            if (print_all_regs(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
        }
        else if (strcmp(user_input, "disas") == 0)
        {
            if (disassembly_capstone(pid) == STATUS_FAILURE)
            {
                return STATUS_FAILURE;
            }
        }
        else if (strcmp(user_input, "q") == 0 || strcmp(user_input, "quit") == 0)
        {
            return STATUS_SUCCESS;
        }
        else
        {
            printf("There is no such command. try again.\n");
        }
	}
}

int main (int argc, char * argv[])
{
    if (argc < 2)
    {
        return STATUS_FAILURE;
    }
    char ** debugee_cmdline = &argv[1];
	pid_t child_pid = debug_new_process(debugee_cmdline);
    if (child_pid == STATUS_FAILURE)
    {
        return STATUS_FAILURE;
    }

    int handle_user_status = handle_user(child_pid);

    if (handle_user_status == STATUS_FAILURE)
    {
        printf("There was an error\n");
        goto cleanup;
    }

cleanup:
    if (ptrace(PTRACE_DETACH, child_pid, NULL, NULL) == -1)
    {
        perror("PTRACE_DETACH failed");
        return STATUS_FAILURE;
    }
    return handle_user_status;
}
