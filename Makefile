# p2pchat - works with gcc (Linux) and clang (Termux on Android)
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -D_DEFAULT_SOURCE -D_GNU_SOURCE
SRC      = $(wildcard src/*.c) src/vendor/monocypher.c
OBJ      = $(SRC:.c=.o)
HDR      = $(wildcard src/*.h) src/vendor/monocypher.h

p2pchat: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ)

%.o: %.c $(HDR)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f p2pchat $(OBJ)

.PHONY: clean
