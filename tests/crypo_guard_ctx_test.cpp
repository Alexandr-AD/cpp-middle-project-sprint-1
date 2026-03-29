#include <gtest/gtest.h>
#include <sstream>
#include <string>

#include "crypto_guard_ctx.h"

// TEST(TestComponentName, SimpleCheck) { EXPECT_EQ(1 + 1, 2); }
TEST(CryptoGuardCtx, EncryptSucces) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::string original = "Hello, World!";
    std::stringstream in(original);
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    out.seekg(0);
    out.clear();
    in.seekg(0);
    in.clear();
    ASSERT_TRUE(!out.str().empty());
    ASSERT_TRUE(in.str() != out.str());
}
TEST(CryptoGuardCtx, EncryptEmptyInput) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream in;
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    out.seekg(0);
    out.clear();
    ASSERT_TRUE(out.str().size() == 16);
}
TEST(CryptoGuardCtx, EncryptInvalidStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream in("data");
    std::stringstream out;
    in.setstate(std::ios::badbit);

    ASSERT_THROW(ctx.EncryptFile(in, out, "12341234"), std::runtime_error);
}
TEST(CryptoGuardCtx, DecryptSucces) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::string original = "Hello, World!";
    std::stringstream in(original);
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    out.seekg(0);
    out.clear();
    in.seekg(0);
    in.clear();
    ctx.DecryptFile(out, in, "12341234");
    in.seekg(0);
    in.clear();
    out.seekg(0);
    out.clear();
    ASSERT_TRUE(!in.str().empty());
    ASSERT_TRUE(in.str() != out.str());
}
TEST(CryptoGuardCtx, DecryptEmptyInput) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream in;
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    ctx.DecryptFile(out, in, "12341234");
    ASSERT_TRUE(in.str().empty());
}
TEST(CryptoGuardCtx, DecryptInvalidStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream in("data");
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    in.setstate(std::ios::badbit);

    ASSERT_THROW(ctx.DecryptFile(out, in, "12341234");, std::runtime_error);
}
TEST(CryptoGuardCtx, EncryptDecryptCorrect) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::string original = "Hello, World!";
    std::stringstream in(original);
    std::stringstream out;

    ctx.EncryptFile(in, out, "12341234");
    out.seekg(0);
    out.clear();
    in.seekg(0);
    in.clear();
    ctx.DecryptFile(out, in, "12341234");
    in.seekg(0);
    in.clear();

    ASSERT_TRUE(in.str() == original);
}

TEST(CryptoGuardCtx, CheckCumSingle) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::string original = "Hello, World!";
    std::stringstream in(original);
    std::stringstream out;

    auto res1 = ctx.CalculateChecksum(in);

    in.seekg(0);
    in.clear();

    ASSERT_TRUE(res1 != in.str() && !res1.empty());
}

TEST(CryptoGuardCtx, CheckCumEncryptDecrypt) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::string original = "Hello, World!";
    std::stringstream in(original);
    std::stringstream out;

    auto res1 = ctx.CalculateChecksum(in);
    in.seekg(0);
    in.clear();

    ctx.EncryptFile(in, out, "12341234");

    in.seekg(0);
    in.clear();

    out.seekg(0);
    out.clear();

    ctx.DecryptFile(out, in, "12341234");

    in.seekg(0);
    in.clear();

    auto res2 = ctx.CalculateChecksum(in);

    ASSERT_TRUE(res1 == res2);
}