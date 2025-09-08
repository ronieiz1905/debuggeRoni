#ifndef BP_H
#define BP_H

#include <capstone/capstone.h>

#include "utils.h"
#include "proc_maps.h"
#include <signal.h>

enum is_enable{
    DISABLE,
    ENABLE
};

struct bp_data{
	uint64_t addr;
	unsigned char data;
	enum is_enable is_enabled;
    int bp_id;
};

extern struct bp_data * g_bp_list;

int create_bp(uint64_t hex_addr, pid_t pid);
int single_step(pid_t pid);
int check_bp_exist(uint64_t ptr_addr);
int del_bp(int bp_id, pid_t pid);
void set_enable_or_disable_bp(enum is_enable is_enable_bp, struct bp_data * bp);
int restore_addr_data_bp(struct bp_data bp, pid_t pid);
long set_int3_in_addr(pid_t pid, uint64_t hex_addr);
int handle_bp(pid_t pid);
int create_temp_bp(pid_t pid, uint64_t addr);
int next_instruction(pid_t pid);
void print_i_b (void);
int set_enable_bp(size_t bp_id, pid_t pid);
int set_disable_bp(size_t bp_id, pid_t pid);
void del_all_bp(void);
int create_bp_cmd(pid_t pid, char * bp_cmd);

#endif