#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <fstream>
#include <iostream>
#include <openssl/evp.h>

int main(int argc, char *argv[]) {

    CryptoGuard::ProgramOptions prOpt;
    prOpt.Parse(argc, argv);

    CryptoGuard::CryptoGuardCtx ctx;

    using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
    // inStream.open( prOpt.GetInputFile());
    // outStream.open(prOpt.GetOutputFile());

    switch (prOpt.GetCommand()) {
    case COMMAND_TYPE::ENCRYPT: {
        std::fstream inStream(prOpt.GetInputFile(), std::ios::in);
        std::fstream outStream(prOpt.GetOutputFile(), std::ios::out);
        ctx.EncryptFile(inStream, outStream, prOpt.GetPassword());
        break;
    }
    case COMMAND_TYPE::DECRYPT: {
        std::fstream inStream(prOpt.GetInputFile(), std::ios::in);
        std::fstream outStream(prOpt.GetOutputFile(), std::ios::out);
        ctx.DecryptFile(inStream, outStream, prOpt.GetPassword());
        break;
    }
    case COMMAND_TYPE::CHECKSUM: {
        std::fstream inStream(prOpt.GetInputFile(), std::ios::in);
        std::cout << ctx.CalculateChecksum(inStream);
        break;
    }
    default:
        break;
    }

    return 0;
}