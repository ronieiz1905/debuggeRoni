#ifndef BP_H
#define BP_H

#include "utils.h"
#include "proc_maps.h"
#include <signal.h>

struct bp_data{
	uint64_t addr;
	unsigned char data;
	char is_enabled;
    int bp_id;
};

extern struct bp_data * g_bp_list;

int create_bp(uint64_t hex_addr, pid_t pid);
int single_step(pid_t pid);
int check_bp_exist(uint64_t ptr_addr);
int del_bp(uint64_t addr_bp_to_del);
void set_enable_or_disable_bp(char is_enable_bp, struct bp_data bp);
int restore_addr_data_bp(struct bp_data bp, pid_t pid);
char set_int3_in_addr(pid_t pid, uint64_t hex_addr);
int handle_bp(pid_t pid);
int create_bp_cmd(pid_t pid, char * bp_cmd);

#endif