
#include <array>
#include <cstddef>
#include <iomanip>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "crypto_guard_ctx.h"

namespace CryptoGuard {

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(([](EVP_CIPHER_CTX *ctx) { EVP_CIPHER_CTX_free(ctx); }))>;
using CipherMDCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(([](EVP_MD_CTX *ctx) { EVP_MD_CTX_free(ctx); }))>;

class CryptoGuardCtx::Impl {
private:
    struct AesCipherParams {
        static const size_t KEY_SIZE = 32;             // AES-256 key size
        static const size_t IV_SIZE = 16;              // AES block size (IV length)
        const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

        int encrypt;                              // 1 for encryption, 0 for decryption
        std::array<unsigned char, KEY_SIZE> key;  // Encryption key
        std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
    };
    enum CryptFlag { ENCRYPT = 0, DECRYPT = 1 };
    void CryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password, CryptFlag flag);
    AesCipherParams CreateChiperParamsFromPassword(std::string_view password);

private:
    static constexpr size_t BLOCK_SIZE = 4096;

public:
    Impl();
    ~Impl();

    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);
    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);
    std::string CalculateChecksum(std::iostream &inStream) const;
};

[[nodiscard]] std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) const {
    return pImpl_->CalculateChecksum(inStream);
}

void CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->EncryptFile(inStream, outStream, password);
}
void CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::Impl::CalculateChecksum(std::iostream &inStream) const {
    if (!inStream.good()) {
        throw std::runtime_error("in stream bad before reed");
    }
    const EVP_MD *md = EVP_sha256();
    CipherMDCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_MD_CTX_new error");
    }
    if (!EVP_DigestInit_ex2(ctx.get(), md, nullptr)) {
        throw std::runtime_error("Message EVP_DigestInit_ex2 initialization failed\n");
    }
    std::vector<unsigned char> buf(BLOCK_SIZE);
    while (!inStream.eof()) {
        inStream.read(reinterpret_cast<char *>(buf.data()), buf.size());
        if (!inStream.fail()) {
            throw std::runtime_error("in stream fail");
        }
        size_t bytesRead = inStream.gcount();
        if (!bytesRead) {
            break;
        }
        if (!EVP_DigestUpdate(ctx.get(), buf.data(), bytesRead)) {
            throw std::runtime_error("Message EVP_DigestUpdate failed\n");
        }
    }
    // unsigned char hash[EVP_MAX_MD_SIZE];
    std::array<unsigned char, EVP_MAX_MD_SIZE> hash;
    unsigned int hash_len = 0;
    if (!EVP_DigestFinal_ex(ctx.get(), hash.data(), &hash_len)) {
        throw std::runtime_error("Message digest finalization failed\n");
    }
    std::stringstream ss;
    for (int i = 0; i < hash_len; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    }

    return ss.str();
}

void CryptoGuardCtx::Impl::CryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password,
                                     CryptFlag flag) {
    if (inStream.bad()) {
        throw std::runtime_error("in stream bad");
    }
    if (outStream.bad()) {
        throw std::runtime_error("out stream bad");
    }
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("Failed to create cipher context");
    }
    // OpenSSL_add_all_algorithms();

    AesCipherParams params = CreateChiperParamsFromPassword(password);
    params.encrypt = flag == ENCRYPT ? 1 : 0;
    int resCreate =
        EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt);
    if (resCreate != 1) {
        throw std::runtime_error("EVP_CipherInit_ex err");
    }

    std::vector<unsigned char> outBuf(BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH);
    std::vector<unsigned char> inBuf(BLOCK_SIZE);
    int outLen = 0;
    while (!inStream.eof()) {

        inStream.read(reinterpret_cast<char *>(inBuf.data()), inBuf.size());
        if (!inStream.fail()) {
            throw std::runtime_error("in stream fail");
        }

        size_t bytesRead = inStream.gcount();
        if (!bytesRead) {
            break;
        }

        if (EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, inBuf.data(), static_cast<int>(bytesRead)) != 1) {
            throw std::runtime_error("EVP_CipherUpdate error");
        }

        outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);
        if (outStream.fail()) {
            throw std::runtime_error("out stream fail");
        }
    }  // while
    if (EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen) != 1) {
        throw std::runtime_error("EVP_CipherFinal_ex err");
    }
    outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);
    if (outStream.fail()) {
        throw std::runtime_error("out stream fail");
    }
    // EVP_cleanup();
}

void CryptoGuardCtx::Impl::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    CryptFile(inStream, outStream, password, ENCRYPT);
}
void CryptoGuardCtx::Impl::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    CryptFile(inStream, outStream, password, DECRYPT);
}

CryptoGuardCtx::Impl::Impl() = default;
CryptoGuardCtx::Impl::AesCipherParams CryptoGuardCtx::Impl::CreateChiperParamsFromPassword(std::string_view password) {
    AesCipherParams params;
    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                params.key.data(), params.iv.data());

    if (result == 0) {
        throw std::runtime_error{"Failed to create a key from password"};
    }

    return params;
}

CryptoGuardCtx::Impl::~Impl() = default;

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) { OpenSSL_add_all_algorithms(); }
CryptoGuardCtx::~CryptoGuardCtx() { EVP_cleanup(); }

}  // namespace CryptoGuard
