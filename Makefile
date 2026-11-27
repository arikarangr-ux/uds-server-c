CC      ?= gcc
CFLAGS  ?= -std=c99 -Wall -Wextra -Wpedantic -Werror -Wconversion -O2
INC     := -Iinclude
BUILD   := build

.PHONY: all test demo clean

all: test demo

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/test_uds: src/uds.c tests/test_uds.c include/uds.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) src/uds.c tests/test_uds.c -o $@

$(BUILD)/demo: src/uds.c examples/demo.c include/uds.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) src/uds.c examples/demo.c -o $@

test: $(BUILD)/test_uds
	./$(BUILD)/test_uds

demo: $(BUILD)/demo
	./$(BUILD)/demo

clean:
	rm -rf $(BUILD)
