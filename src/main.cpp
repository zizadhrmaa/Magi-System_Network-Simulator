#include "cli.hpp"
#include "milestone0/simulator.hpp"
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc >= 2) {
        std::string filename = argv[1];
        std::cout << "[Magi] Memuat topologi awal dari '" << filename << "'...\n";
        if (!Simulator::getInstance().load(filename)) {
            std::cout << "[Magi] Gagal memuat file — memulai dengan topologi kosong.\n";
        }
    }

    CLI cli;
    cli.run();
    return 0;
}
