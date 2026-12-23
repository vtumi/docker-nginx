#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

struct SessionStatus {
	bool valid;
	bool renew;
};

inline SessionStatus session_status(uint64_t now, uint64_t issued, uint64_t original, uint64_t duration) {
	if (issued > now + 60 || original > issued + 60)
		return {false, false};

	const uint64_t expiry = issued + duration;
	const uint64_t limit = original + 4 * duration;
	if (now >= expiry || now >= limit)
		return {false, false};
	return {true, expiry < limit && expiry - now < duration / 2};
}

// Prevents TOTP code reuse within the validity window across all worker threads.
class TotpReplayCache {
private:
	// Only configured (host, path, username) tuples reach this map. Its size
	// is bounded by the loaded credentials, independent of request volume.
	std::mutex mu;
	std::unordered_map<std::string, uint32_t> last_epoch;

public:
	bool accept_and_record(const std::string& key, uint32_t epoch) {
		std::lock_guard<std::mutex> lock(mu);
		auto it = last_epoch.find(key);
		if (it != last_epoch.end()) {
			if (epoch <= it->second)
				return false;
			it->second = epoch;
			return true;
		}
		last_epoch.emplace(key, epoch);
		return true;
	}
};
