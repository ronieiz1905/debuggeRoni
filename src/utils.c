#include "utils.h"

int set_regs(pid_t pid, struct user_regs_struct * regs)
{
	if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1)
	{
		perror("PTRACE_SETREGS fails");
		return STATUS_FAILURE;
	}
	return STATUS_SUCCESS;
}

int get_regs(pid_t pid, struct user_regs_struct * regs)
{
	if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1)
	{
		perror("PTRACE_GETREGS fails");
		return STATUS_FAILURE;
	}
	return STATUS_SUCCESS;
}
