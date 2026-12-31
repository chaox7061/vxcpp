CXX ?= g++
CC ?= cc
CXXFLAGS ?= -O2 -std=c++17 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2
CFLAGS ?= -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
all: vxcpp
mlkem_native.o: mlkem/mlkem_native.c
	$(CC) $(CFLAGS) -Imlkem -c $< -o $@
main.o: main.cpp
	$(CXX) $(CXXFLAGS) -I. -c $< -o $@
vxcpp: main.o mlkem_native.o
	$(CXX) $(CXXFLAGS) $^ -o $@ -lnghttp2 -lcrypto -lpthread
clean:
	rm -f *.o vxcpp
