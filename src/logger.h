#ifndef __LOGGING__HH__
#define __LOGGING__HH__

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>

static time_t last_midnight() {
	time_t t = time(NULL);
	t -= (t % 86400);
	return t;
}

static std::string logts(bool date = false) {
	char fmtime[128];

	std::chrono::duration<long> seccnt(time(NULL));
	std::chrono::time_point<std::chrono::system_clock> tp(seccnt);

	const std::time_t t = std::chrono::system_clock::to_time_t(tp);
	std::tm utctm;
	localtime_r(&t, &utctm);
	std::strftime(fmtime, sizeof(fmtime), date ? "%Y-%m-%d" : "%Y-%m-%d %H:%M:%S", &utctm);
	return fmtime;
}

static std::string sanitize_log_line(const std::string& s) {
	static constexpr size_t MAX_LINE = 1024;
	std::string out;
	out.reserve(std::min(s.size(), MAX_LINE));
	for (unsigned char c : s) {
		if (out.size() >= MAX_LINE)
			break;
		if (c >= 0x20 && c != 0x7f)
			out.push_back((char)c);
		else
			out.push_back(' ');
	}
	return out;
}

class Logger {
public:
	explicit Logger(std::string logfile)
	 : logfile(logfile) {
		if (logfile.empty()) {
			return;
		}

		// Create/append first log file
		rotatelog();

		// Create thread and start
		flusher = std::thread(&Logger::flushthread, this);
	}

	~Logger() {
		if (logfile.empty()) {
			return;
		}

		// Set end and wake flush thread
		{
			std::unique_lock<std::mutex> lock(waitmu);
			end = true;
		}
		waitcond.notify_all();

		// Wait for thread
		flusher.join();
		if (logfd >= 0) {
			close(logfd);
			logfd = -1;
		}
	}

	void log(const std::string& line) {
		std::string safe = sanitize_log_line(line);
		if (logfile.empty()) {
			std::lock_guard<std::mutex> guard(mu);
			std::cout << logts() << " " << safe << std::endl;
			return;
		}

		// Add line to bounded memory buffer (prevents OOM if disk is full/unwritable)
		{
			std::lock_guard<std::mutex> guard(mu);
			if (logbuffer.size() < MAX_LOG_BUFFER)
				logbuffer += logts() + " " + safe + "\n";
		}

		// Tell flusher to flush this (lazily)
		waitcond.notify_all();
	}

private:
	static constexpr size_t MAX_LOG_BUFFER = 4 * 1024 * 1024;

	void rotatelog() {
		// Try to rotate the log
		std::string localtime = logts(true);
		if (this->logdate == localtime && logfd >= 0)
			return;   // Already using that log

		this->logdate = localtime;
		if (logfd >= 0) {
			close(logfd);
			logfd = -1;
		}

		std::string fn = logfile + "_" + this->logdate;
		logfd = open(fn.c_str(), O_WRONLY | O_APPEND | O_CREAT, S_IRUSR | S_IWUSR);

		// Next run
		next_rotation = last_midnight() + 24 * 60 * 60;
	}

	void flushthread() {
		// Keeps flushing logs to disk periodically
		while (true) {
			std::unique_lock<std::mutex> lock(waitmu);
			waitcond.wait(lock, [this] {
				std::lock_guard<std::mutex> guard(mu);
				return end || !logbuffer.empty();
			});

			bool empty = false;
			bool write_failed = false;
			do {
				if (logfd < 0)
					rotatelog();

				// Read buffer we want to write
				std::string chunk;
				{
					std::lock_guard<std::mutex> guard(mu);
					chunk = logbuffer.substr(0, 256 * 1024);
				}

				if (chunk.empty()) {
					empty = true;
					break;
				}

				// Try to write as much as possible
				size_t writtenbytes = 0;
				if (logfd >= 0) {
					while (writtenbytes < chunk.size()) {
						ssize_t w = write(logfd, chunk.data() + writtenbytes, chunk.size() - writtenbytes);
						if (w > 0) {
							writtenbytes += (size_t)w;
						} else {
							write_failed = true;
							break;
						}
					}
				} else {
					write_failed = true;
				}

				// Remove the written bits
				{
					std::lock_guard<std::mutex> guard(mu);
					if (writtenbytes > 0)
						logbuffer.erase(0, writtenbytes);
					empty = logbuffer.empty();
				}

				// Avoid 100% CPU busy-spin if disk is full or fd failed to open
				if (write_failed) {
					if (!end)
						std::this_thread::sleep_for(std::chrono::milliseconds(100));
					break;
				}

				// Check log rotation
				if (time(NULL) > next_rotation && empty)
					rotatelog();
			} while (!empty);

			if (end && (empty || write_failed))
				break;
		}
	}

	// List of stuff to be flushed
	std::string logbuffer;
	std::mutex mu;

	// Thread that sits in the background flushing stuff
	std::thread flusher;
	std::mutex waitmu;
	std::condition_variable waitcond;
	std::string logdate;
	bool end = false;

	// Log management
	std::string logfile;
	int logfd = -1;
	time_t next_rotation = 0;
};

#endif
