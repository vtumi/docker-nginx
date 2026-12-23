#ifndef __QUEUE__HH__
#define __QUEUE__HH__

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <list>
#include <mutex>

template<typename T>
class ConcurrentQueue {
public:
	explicit ConcurrentQueue(size_t max_items = 1024)
		: max_size_(max_items), nowriter(false) {}

	void close() {
		std::unique_lock<std::mutex> lock(mutex_);
		nowriter = true;
		condvar.notify_all();
	}

	// Bounded non-blocking enqueue; leaves item untouched and returns false when full/closed.
	bool try_push(T&& item) {
		std::unique_lock<std::mutex> lock(mutex_);
		if (nowriter || q.size() >= max_size_)
			return false;
		q.push_back(std::move(item));
		lock.unlock();
		condvar.notify_one();
		return true;
	}

	bool pop(T *item) noexcept {
		std::unique_lock<std::mutex> lock(mutex_);
		while (q.empty() && !nowriter)
			condvar.wait(lock);

		if (!q.empty()) {
			*item = std::move(q.front());
			q.pop_front();
			return true;
		}

		return false;
	}

private:
	size_t max_size_;
	std::list<T> q;                  // list of items
	std::mutex mutex_;               // protection mutex
	std::condition_variable condvar; // Wait variable
	std::atomic<bool> nowriter;      // Indicates no more writes will happen
};

#endif
