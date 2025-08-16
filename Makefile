CC = gcc
CFLAGS = -Wall -Wextra -g
LIBRARY_FLAGS = -lcapstone

SRC_DIR = src
BUILD_DIR = build

SRCS = $(SRC_DIR)/debugger.c $(SRC_DIR)/utils.c $(SRC_DIR)/proc_maps.c $(SRC_DIR)/bp.c
OBJS = $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))
TARGET = $(BUILD_DIR)/debugger

all: $(BUILD_DIR) $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $^ $(LIBRARY_FLAGS) -o $@  

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(SRC_DIR)/%.h
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)/*.o $(TARGET)

.PHONY: all clean
