#ifndef __RATELIMITER__HH__
#define __RATELIMITER__HH__

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <unordered_map>

class RateLimiter {
private:
	static constexpr size_t MAX_TRACKED_IPS = 65536;

	std::unordered_map<uint64_t, uint32_t> limiters;
	mutable std::mutex m;
	std::condition_variable cv;
	uint32_t hits_per_second;
	std::thread refiller;
	bool end;

public:
	// Atomically checks and consumes one quota unit. Returns true if allowed, false if blocked.
	bool allow(uint64_t iphash) {
		std::lock_guard<std::mutex> lock(m);
		auto it = limiters.find(iphash);
		if (it == limiters.end()) {
			// Bound memory against spoofed/distributed floods (fail-closed until next tick)
			if (limiters.size() >= MAX_TRACKED_IPS)
				return false;
			if (hits_per_second == 0)
				return false;
			limiters.emplace(iphash, 1);
			return true;
		}
		if (it->second >= hits_per_second)
			return false;
		it->second++;
		return true;
	}

	explicit RateLimiter(unsigned maxhps)
		: hits_per_second(maxhps), end(false) {
		refiller = std::thread([this] {
			std::unique_lock<std::mutex> lock(m);
			while (!this->end) {
				cv.wait_for(lock, std::chrono::seconds(1), [this] { return this->end; });
				if (!this->end) {
					this->limiters.clear();
				}
			}
		});
	}

	~RateLimiter() {
		{
			std::lock_guard<std::mutex> lock(m);
			end = true;
		}
		cv.notify_all();
		refiller.join();
	}
};

#endif
