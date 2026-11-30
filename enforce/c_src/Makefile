CC ?= clang
CFLAGS ?= -O2 -Wall -Wextra -D_GNU_SOURCE
BIN_DIR = ../bin
TARGET = $(BIN_DIR)/agentguard-executor

all: $(TARGET)

$(TARGET): agentguard-executor.c
	mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $< -o $@
	chmod +x $@

clean:
	rm -f $(TARGET)

.PHONY: all clean
