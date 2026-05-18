CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -O2 -g
CPPFLAGS ?= -D_POSIX_C_SOURCE=200809L -Isrc
LDFLAGS ?=

SRC = src/main.c src/parser.c src/flow_table.c src/stats.c src/pcap.c
OBJ = $(SRC:.c=.o)
TEST_SRC = tests/test_parser.c src/parser.c
TEST_OBJ = $(TEST_SRC:.c=.o)

.PHONY: all clean test run-synthetic

all: packet-analyzer

packet-analyzer: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

tests/test_parser: $(TEST_OBJ)
	$(CC) $(CFLAGS) -o $@ $(TEST_OBJ) $(LDFLAGS)

test: tests/test_parser
	./tests/test_parser

run-synthetic: packet-analyzer
	./packet-analyzer --synthetic 1000000

clean:
	rm -f packet-analyzer tests/test_parser src/*.o tests/*.o
