#pragma once

#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <bcrypt.h>
#include <cstdint>
#include <string>

static std::string hmac_sha1(const std::string& key, const std::string& msg) {
	uint8_t hash[EVP_MAX_MD_SIZE];
	unsigned hsize = sizeof(hash);
	HMAC(EVP_sha1(), key.c_str(), key.size(), (const uint8_t*)msg.c_str(), msg.size(), hash, &hsize);
	return std::string((char*)hash, hsize);
}

static std::string hmac_sha256(const std::string& key, const std::string& msg) {
	uint8_t hash[EVP_MAX_MD_SIZE];
	unsigned hsize = sizeof(hash);
	HMAC(EVP_sha256(), key.c_str(), key.size(), (const uint8_t*)msg.c_str(), msg.size(), hash, &hsize);
	return std::string((char*)hash, hsize);
}

static std::string hmac_sha512(const std::string& key, const std::string& msg) {
	uint8_t hash[EVP_MAX_MD_SIZE];
	unsigned hsize = sizeof(hash);
	HMAC(EVP_sha512(), key.c_str(), key.size(), (const uint8_t*)msg.c_str(), msg.size(), hash, &hsize);
	return std::string((char*)hash, hsize);
}

static bool verify_password(const std::string& input, const std::string& stored) {
	if (stored.empty() || stored[0] != '$') return false;
	return bcrypt_checkpw(input.c_str(), stored.c_str()) == 0;
}

// Use the group's actual bcrypt cost. The result must never grant access.
static void verify_password_dummy(const std::string& input, const std::string& reference) {
	static const char fallback[] = "$2a$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
	(void)bcrypt_checkpw(input.c_str(), reference.empty() ? fallback : reference.c_str());
}

static void secure_zero(void* ptr, size_t len) {
	OPENSSL_cleanse(ptr, len);
}
