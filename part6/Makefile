CC = gcc
CFLAGS = -Wall -Wextra -std=c2x -pthread

all: sender receiver

sender: sender.c common.c common.h
	$(CC) $(CFLAGS) sender.c common.c -o sender

receiver: receiver.c common.c common.h
	$(CC) $(CFLAGS) receiver.c common.c -o receiver

clean:
	rm -f sender receiver

.PHONY: all clean
