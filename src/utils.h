#ifndef UTILS_H
#define UTILS_H

#include <sys/types.h>
#include <sys/wait.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <errno.h>
#include <sys/user.h>

#define STATUS_SUCCESS 0
#define STATUS_FAILURE -1

int set_regs(pid_t pid, struct user_regs_struct * regs);
int get_regs(pid_t pid, struct user_regs_struct * regs);

#endif
