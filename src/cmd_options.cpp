#include "cmd_options.h"
#include <iostream>
#include <string>

namespace CryptoGuard {
namespace po = boost::program_options;
using namespace std;

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    desc_.add_options()("help", "produce help message")("command", po::value<string>(),
                                                        "command encrypt, decrypt, checksum")(
        "input", po::value<string>(), "input file path")("output", po::value<string>(), "output file path")(
        "password", po::value<string>(), "password for encrypt & decrypt");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    po::variables_map vm;
    po::store(po::parse_command_line(argc, argv, desc_), vm);
    po::notify(vm);

    if (vm.count("help")) {
        cout << desc_ << "\n";
        return;
    }
    if (!vm.count("command")) {
        return;
    }
    command_ = commandMapping_.at(vm["command"].as<string>());
    if (vm.count("command")) {
        switch (command_) {
        case COMMAND_TYPE::ENCRYPT:
            break;
        case COMMAND_TYPE::DECRYPT:
            break;
        case COMMAND_TYPE::CHECKSUM:
            break;
        default:
            break;
        }
    }
    if (vm.count("input")) {
        inputFile_ = vm["input"].as<string>();
    }
    if (vm.count("output")) {
        outputFile_ = vm["output"].as<string>();
    }
    if (vm.count("password")) {
        password_ = vm["password"].as<string>();
    }
}

}  // namespace CryptoGuard
