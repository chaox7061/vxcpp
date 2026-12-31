CXX ?= g++
CC ?= cc
CXXFLAGS ?= -O2 -std=c++17 -Wall
CFLAGS ?= -O2
all: vxcpp
mlkem_native.o: mlkem/mlkem_native.c
	$(CC) $(CFLAGS) -Imlkem -c $< -o $@
main.o: main.cpp
	$(CXX) $(CXXFLAGS) -I. -c $< -o $@
vxcpp: main.o mlkem_native.o
	$(CXX) $(CXXFLAGS) $^ -o $@ -lcrypto -lpthread
clean:
	rm -f *.o vxcpp
