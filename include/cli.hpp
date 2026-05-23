#pragma once
#include <string>
#include <vector>

class CLI {
public:
    void run();

private:
    bool running_ = true;
    void processCommand(const std::string& line);
    void cmdCreate (const std::vector<std::string>& args);
    void cmdLink   (const std::vector<std::string>& args);
    void cmdUnlink (const std::vector<std::string>& args);
    void cmdTopology(const std::vector<std::string>& args);
    void cmdVisualize(const std::vector<std::string>& args);
    void cmdSave   (const std::vector<std::string>& args);
    void cmdLoad   (const std::vector<std::string>& args);
    void cmdHelp   ();

    std::vector<std::string> tokenize(const std::string& line) const;

    void printBanner() const;
};
