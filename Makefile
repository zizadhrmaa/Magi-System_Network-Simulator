CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Iinclude
TARGET   := magi

SRCS := src/main.cpp \
        src/cli.cpp \
        src/milestone0/node.cpp \
        src/milestone0/interface.cpp \
        src/milestone0/link.cpp \
        src/milestone0/simulator.cpp \
        src/milestone1/ethernet.cpp \
        src/milestone1/arp.cpp \
        src/milestone1/switch.cpp \
        src/milestone1/host.cpp \
        src/milestone1/router.cpp \
        src/milestone2/ipv4.cpp \
        src/milestone2/icmp.cpp \
        src/milestone3/tcp.cpp \
        src/milestone3/tcp_socket.cpp \
        src/milestone3/udp.cpp \
        src/milestone4/magi_socket.cpp \
        src/milestone4/dns_server.cpp \
        src/milestone4/http.cpp \
        src/milestone4/dhcp_server.cpp

OBJS := $(SRCS:.cpp=.o)

.PHONY: all run clean test test-bonus

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^
	@echo "Build sukses: ./$(TARGET)"

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

run: all
	./$(TARGET)

test: all
	bash test/test_all_indicators.sh
	bash test/test_inter_vlan.sh
	bash test/test_milestone3_hardening.sh
	bash test/test_milestone4.sh
	bash test/test_bonus_visualizer_acl.sh
	bash test/test_bonus_fragmentation.sh
	bash test/test_bonus_nat.sh
	bash test/test_bonus_rip.sh

test-bonus: all
	bash test/test_bonus_features.sh

clean:
	find src -name "*.o" -delete
	rm -f $(TARGET)
	@echo "Cleaned."
help:
	@echo "make        — Build simulator"
	@echo "make run    — Build dan jalankan"
	@echo "make clean  — Hapus file build"
	@echo "make test   — Jalankan semua test indikator milestone"
	@echo "make test-bonus — Jalankan pengecekan bonus fragmentation, NAT, dan RIP"
	@echo "make help   — Tampilkan bantuan ini"
