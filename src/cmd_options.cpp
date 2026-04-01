#include <filesystem>
#include <iostream>
#include <print>
#include <stdexcept>
#include <string>

#include "cmd_options.h"

namespace CryptoGuard {
namespace po = boost::program_options;
using namespace std;

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    desc_.add_options()("help", "produce help message")("command", po::value<string>() /* ->required() */,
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
    if (vm.count("command")) {
        command_ = commandMapping_.at(vm["command"].as<string>());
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
    Validate();
}

void ProgramOptions::Validate() {
    namespace fs = std::filesystem;
    if (command_ == COMMAND_TYPE::ENCRYPT || command_ == COMMAND_TYPE::DECRYPT) {
        if (inputFile_.empty()) {
            throw std::runtime_error("input file path is empty!");
        }
        if (outputFile_.empty()) {
            throw std::runtime_error("output file path is empty!");
        }
        if (password_.empty()) {
            throw std::runtime_error("passowd is empty!");
        }
        try {
            auto input = fs::weakly_canonical(inputFile_);
            auto output = fs::weakly_canonical(outputFile_);
            if (input == output) {
                throw std::runtime_error("input & output files are equal");
            }
        } catch (const fs::filesystem_error &e) {
            throw std::runtime_error("wrong path");
        }
    } else if (command_ == COMMAND_TYPE::CHECKSUM) {
        if (inputFile_.empty()) {
            throw std::runtime_error("input file path for check is empty!");
        }
        if (!outputFile_.empty() || !password_.empty()) {
            std::print(std::cerr, "extra params are entered\n");
        }
    }
}

}  // namespace CryptoGuard
