# ============================================================
# Makefile for KLRT-ABS-C
# ============================================================
# Source file: KLRT-ABS.c
# Dependencies:
#   - GCC
#   - PBC library
#   - GMP library
#   - Math library
#
# Usage:
#   make        Compile the project
#   make run    Compile and run
#   make clean  Remove generated binary and object files
# ============================================================

CC      = gcc
CFLAGS  = -Wall -O2
LIBS    = -lpbc -lgmp -lm

TARGET  = klrt_abs
SRC     = KLRT-ABS.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LIBS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET) *.o

.PHONY: all run clean
