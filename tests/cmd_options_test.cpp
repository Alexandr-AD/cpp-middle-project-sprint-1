#include <sstream>
#include <stdexcept>
#include <streambuf>

#include <gtest/gtest.h>

#include "cmd_options.h"

TEST(ProgramOptions, EncryptTest) {
    CryptoGuard::ProgramOptions opts;

    const char *args[] = {"CryptoGuard", "--command", "encrypt",    "--input", "in.txt",
                          "--output",    "out.txt",   "--password", "123456"};
    int argc = sizeof(args) / sizeof(args[0]);

    opts.Parse(argc, const_cast<char **>(args));

    EXPECT_EQ(opts.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
}

TEST(ProgramOptions, DecryptTest) {
    CryptoGuard::ProgramOptions opts;

    const char *args[] = {"CryptoGuard", "--command", "decrypt",    "--input", "in.txt",
                          "--output",    "out.txt",   "--password", "123456"};
    int argc = sizeof(args) / sizeof(args[0]);

    opts.Parse(argc, const_cast<char **>(args));

    EXPECT_EQ(opts.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);
}

TEST(ProgramOptions, ChecksumTest) {
    CryptoGuard::ProgramOptions opts;

    const char *args[] = {"CryptoGuard", "--command", "checksum",   "--input", "in.txt",
                          "--output",    "out.txt",   "--password", "123456"};
    int argc = sizeof(args) / sizeof(args[0]);

    opts.Parse(argc, const_cast<char **>(args));

    EXPECT_EQ(opts.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);
}
TEST(ProgramOptions, InTest) {
    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--command", "encrypt",    "--input", "in.txt",
                          "--output",    "out.txt",   "--password", "123456"};

    // std::cout << opts.GetInputFile() << std::endl;
    int argc = sizeof(args) / sizeof(args[0]);

    opts.Parse(argc, const_cast<char **>(args));

    EXPECT_EQ(opts.GetInputFile(), "in.txt");
}
TEST(ProgramOptions, OutTest) {
    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--command", "encrypt",    "--input", "out.txt",
                          "--output",    "input.txt", "--password", "123456"};

    // std::cout << opts.GetOutputFile() << std::endl;
    int argc = sizeof(args) / sizeof(args[0]);

    opts.Parse(argc, const_cast<char **>(args));

    EXPECT_EQ(opts.GetOutputFile(), "input.txt");
}

TEST(ProgramOptions, HelpOutputsDescription) {
    std::streambuf *original = std::cout.rdbuf();
    std::stringstream output;

    std::cout.rdbuf(output.rdbuf());

    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--help"};
    opts.Parse(2, const_cast<char **>(args));

    std::cout.rdbuf(original);

    EXPECT_TRUE(output.str().find("Allowed options") != std::string::npos);
}
TEST(ProgramOptions, OutExept) {
    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--command", "encrypt", "--input", "out.txt", "--password", "123456"};

    // std::cout << opts.GetOutputFile() << std::endl;
    int argc = sizeof(args) / sizeof(args[0]);

    ASSERT_THROW(opts.Parse(argc, const_cast<char **>(args)), std::runtime_error);

    // EXPECT_EQ(opts.GetOutputFile(), "input.txt");
}
TEST(ProgramOptions, InExept) {
    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--command", "encrypt", "--output", "input.txt", "--password", "123456"};

    // std::cout << opts.GetOutputFile() << std::endl;
    int argc = sizeof(args) / sizeof(args[0]);

    ASSERT_THROW(opts.Parse(argc, const_cast<char **>(args)), std::runtime_error);

    // EXPECT_EQ(opts.GetOutputFile(), "input.txt");
}
TEST(ProgramOptions, PasswdExept) {
    CryptoGuard::ProgramOptions opts;
    const char *args[] = {"CryptoGuard", "--command", "encrypt", "--input", "out.txt", "--output", "input.txt"};

    // std::cout << opts.GetOutputFile() << std::endl;
    int argc = sizeof(args) / sizeof(args[0]);

    ASSERT_THROW(opts.Parse(argc, const_cast<char **>(args)), std::runtime_error);

    // EXPECT_EQ(opts.GetOutputFile(), "input.txt");
}