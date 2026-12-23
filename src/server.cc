// Nginx authentication via TOTP. Subrequest authentication
// using a local FastCGI server.

// The auth endpoint is at /auth
// The server will produce a 401 error whenever the request
// lacks the right authentication Cookie. This error must be
// caught by nginx and handled as a redirection to /login
// which will serve the login page configured.
// Once login is completed correctly, the cookie will be set
// and visiting the endpoint will produce a redirect to the
// original website.

#include <algorithm>
#include <arpa/inet.h>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcgio.h>
#include <fstream>
#include <iostream>
#include <libconfig.h>
#include <list>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <regex>
#include <signal.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "auth_crypto.h"
#include "logger.h"
#include "queue.h"
#include "ratelimit.h"
#include "session.h"
#include "templates.h"
#include "util.h"

#define TOTP_DEF_DIGITS         6
#define TOTP_DEF_PERIOD        30
#define TOTP_DEF_GENS           1      // Allows a window of 90s by default
#define TOTP_DEF_ALGO      "sha1"

enum htAlgo {
	hAlgoSha1    = 0,
	hAlgoSha256  = 1,
	hAlgoSha512  = 2
};

const std::unordered_map<std::string, htAlgo> algnames = {
	{"sha1",    hAlgoSha1},
	{"sha-256", hAlgoSha256},
	{"sha-512", hAlgoSha512},
};

// Use some reasonable default.
int nthreads = 4;

#define MAX_REQ_SIZE    (4*1024)
#define RET_ERR(x) { std::cerr << x << std::endl; return 1; }

typedef std::unordered_map<std::string, std::string> StrMap;

struct cred_t {
	std::string username;  // Username
	std::string password;  // Password (bcrypt hash)
	std::string totp;      // TOTP (binary)
	unsigned sduration;    // Duration of a valid session (seconds)
	unsigned digits;       // Digits of TOTP
	unsigned period;       // Period of TOTP
	htAlgo algorithm;      // TOTP hashing algorithm
	std::string path;      // Path
};

struct web_t {
	std::string webtemplate;      // Template to use
	unsigned totp_generations;    // 0 means only current code is valid,
	                              // 1 means previous and next code is also valid
	                              // 2 means the 2 previous and next codes are also valid, etc
	std::unordered_map<std::string, std::vector<cred_t>> users;  // Path -> Credentials
};

std::unordered_map<std::string, web_t> webcfg;   // Hostname -> Config

struct web_req {
	std::string method, host, uri, request_uri, follow_page;
	StrMap postvars;
	std::vector<std::string> tokens;
	uint64_t ip64 = 0;
	bool is_https = false;
};

struct auth_result {
	bool valid = false;
	std::string user;
	std::string path;
	uint64_t orig_ets = 0;
	bool renew = false;
};

class AuthenticationServer {
private:
	// Secret 'random' string that is used to authenticate cookies
	std::string cookie_secret;

	// Shared queue
	ConcurrentQueue<std::unique_ptr<FCGX_Request>> *rq;

	// Rate limiter for auth attempts
	RateLimiter* const rl;

	// TOTP replay protection cache
	TotpReplayCache* const replay_cache;

	// Event logging
	Logger *logger;

	// Website configuration
	const std::unordered_map<std::string, web_t>& webcfg;

	// Thread to spawn (MUST be declared last / started after all members are initialized)
	std::thread cthread;

	std::string create_cookie(const std::string& host, const std::string& user,
	                          const std::string& path, uint64_t orig_ets, bool is_https) {
		uint64_t now = (uint64_t)time(0);
		if (orig_ets == 0)
			orig_ets = now;
		// Format: ets:orig_ets:hex(path:user):hex(hmac(host:ets:orig_ets:hex(path:user)))
		std::string payload = std::to_string(now) + ":" + std::to_string(orig_ets) + ":" +
		                      hexencode(path + ":" + user);
		std::string mac_input = host + ":" + payload;
		std::string token = payload + ":" + hexencode(hmac_sha256(this->cookie_secret, mac_input));
		std::string cookie = "authentication-token=" + token +
		                     "; Path=" + path + "; HttpOnly; SameSite=Strict";
		if (is_https)
			cookie += "; Secure";
		return cookie;
	}

	// Validates the cookie and returns auth result with user info.
	auth_result check_cookie(const std::string& cookie, const std::string& host,
	                         const web_t *wcfg, const std::string& path) {
		auth_result res;
		// Format: ets:orig_ets:hex(path:user):hex(hmac)
		auto p1 = cookie.find(':');
		if (p1 == std::string::npos)
			return res;
		auto p2 = cookie.find(':', p1 + 1);
		if (p2 == std::string::npos)
			return res;
		auto p3 = cookie.find(':', p2 + 1);
		if (p3 == std::string::npos)
			return res;

		uint64_t ets = 0, orig_ets = 0;
		if (!parse_uint64_strict(cookie.substr(0, p1), ets))
			return res;
		if (!parse_uint64_strict(cookie.substr(p1 + 1, p2 - p1 - 1), orig_ets))
			return res;

		std::string path_user = hexdecode(cookie.substr(p2 + 1, p3 - p2 - 1));
		std::string hmac = hexdecode(cookie.substr(p3 + 1));
		if (path_user.empty() || hmac.empty())
			return res;

		// Verify HMAC bound to current hostname BEFORE trusting any parsed fields
		std::string mac_input = host + ":" + cookie.substr(0, p3);
		std::string hmac_calc = hmac_sha256(this->cookie_secret, mac_input);
		if (hmac.size() != hmac_calc.size() ||
		    CRYPTO_memcmp(hmac.c_str(), hmac_calc.c_str(), hmac_calc.size()) != 0) {
			return res;
		}

		size_t colon_pos = path_user.find(':');
		if (colon_pos == std::string::npos)
			return res;
		std::string user_path = path_user.substr(0, colon_pos);
		std::string user = path_user.substr(colon_pos + 1);

		if (user_path != path)
			return res;

		auto uit = wcfg->users.find(user_path);
		if (uit == wcfg->users.end())
			return res;

		uint64_t now = (uint64_t)time(0);

		for (const auto& user_cred : uit->second) {
			if (user == user_cred.username) {
				auto status = session_status(now, ets, orig_ets, user_cred.sduration);
				if (!status.valid)
					return res;

				res.valid = true;
				res.user = user;
				res.path = user_path;
				res.orig_ets = orig_ets;
				res.renew = status.renew;
				return res;
			}
		}

		return res;
	}

	std::string process_req(web_req *req, const web_t *wcfg) {
		std::string raw_rpage = req->follow_page;
		if (raw_rpage.empty())
			raw_rpage = req->postvars["follow_page"];

		if (ends_with(req->uri, "/auth")) {
			// DOCUMENT_URI routes the subrequest. Only the original request
			// path determines which credential group can authorize the resource.
			std::string scope = matching_path(wcfg->users, normalized_request_path(req->request_uri));
			if (req->request_uri.empty() && wcfg->users.size() == 1 && wcfg->users.count("/"))
				scope = "/"; // Existing root-only deployments.
			auth_result ar;
			if (!scope.empty()) {
				for (const auto& token : req->tokens) {
					ar = check_cookie(token, req->host, wcfg, scope);
					if (ar.valid)
						break;
				}
			}
			logger->log("Requested auth with result: " + std::to_string(ar.valid));
			if (ar.valid) {
				std::string resp = "Status: 200\r\n";
				// Sliding renewal: refresh cookie when remaining < half duration (capped by max_expiry)
				if (ar.renew)
					resp += "Set-Cookie: " + create_cookie(req->host, ar.user, ar.path, ar.orig_ets, req->is_https) + "\r\n";
				resp += "Content-Type: text/plain\r\n"
				        "Content-Length: 24\r\n\r\nAuthentication Succeeded";
				return resp;
			} else {
				return "Status: 401\r\nContent-Type: text/plain\r\n"
				       "Content-Length: 21\r\n\r\nAuthentication Denied";
			}
		} else if (ends_with(req->uri, "/login")) {
			std::string default_page = endpoint_directory(req->request_uri, req->uri);
			std::string rpage = sanitize_redirect(raw_rpage, req->host, default_page);

			bool lerror = false;
			if (req->method == "POST") {
				// Atomically enforce rate limit on POST login attempts
				if (!rl->allow(req->ip64)) {
					logger->log("Rate limit hit for ip id " + std::to_string(req->ip64));
					return "Status: 429\r\nContent-Type: text/plain\r\n"
					       "Content-Length: 34\r\n\r\nToo many requests, request blocked";
				}

				std::string user = req->postvars["username"];
				const std::string& pass = req->postvars["password"];
				std::string totp_str = trim(req->postvars["totp"]);

				// A shared login endpoint can serve several protected directories.
				auto scope = matching_path(wcfg->users, redirect_path(rpage));
				auto group = wcfg->users.find(scope);
				if (group != wcfg->users.end()) {
					const auto& users = group->second;
					bool user_found = false;
					for (const auto& user_cred : users) {
						if (user != user_cred.username)
							continue;

						user_found = true;
						if (!verify_password(pass, user_cred.password)) {
							logger->log("Failed login for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri) + ": invalid password");
							break;
						}
						unsigned totp = 0;
						uint32_t matched_epoch = 0;
						if (!parse_totp_digits(totp_str, user_cred.digits, totp) ||
						    !totp_valid(user_cred, totp, wcfg->totp_generations, &matched_epoch)) {
							logger->log("Failed login for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri) + ": invalid TOTP");
							break;
						}
						std::string replay_key = req->host + '\0' + user_cred.path + '\0' + user;
						if (!replay_cache->accept_and_record(replay_key, matched_epoch)) {
							logger->log("Failed login for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri) + ": replayed TOTP");
							break;
						}

						logger->log("Login successful for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri));

						// Render a redirect response with host-bound cookie and sanitized Location
						std::string cookie = create_cookie(req->host, user, user_cred.path, 0, req->is_https);
						return "Status: 302\r\nSet-Cookie: " + cookie +
						       "\r\nLocation: " + rpage + "\r\n\r\n";
					}

					if (!user_found) {
						// Equalize timing to mitigate username enumeration
						verify_password_dummy(pass, users.front().password);
						logger->log("Failed login for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri) + ": user not found");
					}
				} else {
					verify_password_dummy(pass, {});
					logger->log("Failed login for user " + sanitize_log(user) + " on path " + sanitize_log(req->uri) + ": no users configured");
				}

				lerror = true;   // Render login page with err message
			}

			// Renders the login page with HTML-escaped host and follow_page (prevents XSS)
			if (!templates.count(wcfg->webtemplate))
				return "Status: 500\r\nContent-Type: text/plain\r\n"
				       "Content-Length: 23\r\n\r\nCould not find template";
			else {
				std::string page = templates.at(wcfg->webtemplate)(
					html_escape(req->host), html_escape(rpage), lerror);
				return "Status: 200\r\nContent-Type: text/html; charset=utf-8\r\n"
				       "X-Content-Type-Options: nosniff\r\n"
				       "X-Frame-Options: DENY\r\n"
				       "Content-Length: " + std::to_string(page.size()) + "\r\n\r\n" + page;
			}
		} else if (ends_with(req->uri, "/logout")) {
			std::string base_path = endpoint_directory(req->request_uri, req->uri);
			// Clear only the directory selected by this logout endpoint, even
			// when its cookie is expired or a parent cookie was also sent.
			std::string logout_path = matching_path(wcfg->users, normalized_request_path(base_path));
			std::string default_login = base_path + "login";
			std::string rpage = sanitize_redirect(raw_rpage, req->host, default_login);

			logger->log("Logout requested");
			// Redirect to sanitized page deleting cookie
			std::string resp = "Status: 302\r\n";
			if (!logout_path.empty()) {
				resp += "Set-Cookie: authentication-token=null; Path=" + logout_path +
				        "; HttpOnly; SameSite=Strict; Max-Age=0";
				if (req->is_https)
					resp += "; Secure";
				resp += "\r\n";
			}
			return resp + "Location: " + rpage + "\r\n\r\n";
		}
		logger->log("Unknown request for URL: " + sanitize_log(req->uri));
		return "Status: 404\r\nContent-Type: text/plain\r\n"
		       "Content-Length: 48\r\n\r\nNot found, valid endpoints: /auth /login /logout";
	}

public:
	AuthenticationServer(ConcurrentQueue<std::unique_ptr<FCGX_Request>> *rq,
		std::string csecret, RateLimiter* const rl, TotpReplayCache* const replay_cache,
		Logger *logger, const std::unordered_map<std::string, web_t>& webcfg)
	: cookie_secret(std::move(csecret)),
	  rq(rq), rl(rl), replay_cache(replay_cache), logger(logger), webcfg(webcfg)
	{
		// Start worker thread only AFTER all fields (including cookie_secret) are initialized
		cthread = std::thread(&AuthenticationServer::work, this);
	}

	~AuthenticationServer() {
		// Now join the thread
		cthread.join();
	}

	bool totp_valid(const cred_t& user, unsigned input, unsigned generations, uint32_t *matched_epoch = nullptr) {
		uint32_t ct = (uint32_t)(time(0) / user.period);
		for (int i = -(signed)generations; i <= (signed)generations; i++) {
			uint32_t epoch = (uint32_t)((int64_t)ct + i);
			if (totp_calc(user.totp, user.algorithm, (uint8_t)user.digits, epoch) == input) {
				if (matched_epoch)
					*matched_epoch = epoch;
				return true;
			}
		}
		return false;
	}

	static unsigned totp_calc(const std::string& key, htAlgo algo, uint8_t digits, uint32_t epoch) {
		const uint32_t po10[] = {
			1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000 };
		std::string(* const algtbl[])(const std::string&, const std::string&) = {
			hmac_sha1, hmac_sha256, hmac_sha512
		};
		// Key comes in binary format already!
		// Concatenate the epoch in big endian fashion
		uint8_t msg[8] = {
			0, 0, 0, 0,
			(uint8_t)(epoch >> 24),
			(uint8_t)((epoch >> 16) & 255),
			(uint8_t)((epoch >>  8) & 255),
			(uint8_t)(epoch & 255)
		};

		std::string hashs = algtbl[(unsigned)algo](key, std::string((char*)msg, sizeof(msg)));
		if (hashs.size() < 20)
			return 0;
		const uint8_t *hash = (const uint8_t*)hashs.c_str();

		// The last nibble of the hash is an offset:
		unsigned off = hash[hashs.size() - 1] & 15;
		// The result is a substr in hash at that offset (pick 32 bits)
		uint32_t value = ((uint32_t)hash[off] << 24) | ((uint32_t)hash[off+1] << 16) |
		                 ((uint32_t)hash[off+2] << 8) | (uint32_t)hash[off+3];
		value &= 0x7fffffff;
		return value % po10[digits];
	}

	// Receives requests and processes them by replying via FastCGI.
	void work() {
		std::unique_ptr<FCGX_Request> req;
		while (rq->pop(&req)) {
			// Read request body safely using actual bytes read (gcount), never uninitialized stack
			int bsize = atoi(FCGX_GetParam("CONTENT_LENGTH", req->envp) ?: "0");
			bsize = std::max(0, std::min(bsize, MAX_REQ_SIZE));

			// Get streams to write
			fcgi_streambuf reqout(req->out);
			fcgi_streambuf reqin(req->in);
			std::iostream obuf(&reqout);
			std::iostream ibuf(&reqin);

			char body[MAX_REQ_SIZE + 1];
			std::memset(body, 0, sizeof(body));
			if (bsize > 0) {
				ibuf.read(body, bsize);
				std::streamsize nread = ibuf.gcount();
				if (nread < 0) nread = 0;
				if (nread > MAX_REQ_SIZE) nread = MAX_REQ_SIZE;
				body[nread] = 0;
			}

			// Find out basic info
			web_req wreq;
			wreq.method   = FCGX_GetParam("REQUEST_METHOD", req->envp) ?: "";
			wreq.uri      = FCGX_GetParam("DOCUMENT_URI", req->envp) ?: "";
			wreq.request_uri = FCGX_GetParam("REQUEST_URI", req->envp) ?: "";
			wreq.follow_page = query_redirect(FCGX_GetParam("QUERY_STRING", req->envp) ?: "");
			wreq.postvars = parse_vars(body);
			wreq.host     = FCGX_GetParam("HTTP_HOST", req->envp) ?: "";
			wreq.tokens   = auth_tokens(FCGX_GetParam("HTTP_COOKIE", req->envp) ?: "");

			// Immediately scrub raw request body buffer from stack
			secure_zero(body, sizeof(body));

			// Detect HTTPS to set Secure cookie flag automatically
			std::string https_param = to_lower_ascii(FCGX_GetParam("HTTPS", req->envp) ?: "");
			std::string req_scheme  = to_lower_ascii(FCGX_GetParam("REQUEST_SCHEME", req->envp) ?: "");
			std::string fwd_proto   = to_lower_ascii(FCGX_GetParam("HTTP_X_FORWARDED_PROTO", req->envp) ?: "");
			wreq.is_https = (https_param == "on" || https_param == "1" ||
			                 req_scheme == "https" || fwd_proto == "https");

			// Extract source IP (distinct 64-bit hash for IPv4 vs full 128-bit IPv6)
			const char *sip = FCGX_GetParam("REMOTE_ADDR", req->envp) ?: "0.0.0.0";
			struct in6_addr res6;
			struct in_addr res4;
			if (inet_pton(AF_INET6, sip, &res6) == 1) {
				uint64_t hi = 0, lo = 0;
				std::memcpy(&hi, res6.s6_addr, 8);
				std::memcpy(&lo, res6.s6_addr + 8, 8);
				wreq.ip64 = (hi ^ (lo * 0x9e3779b97f4a7c15ULL)) | (1ULL << 63);
			} else if (inet_pton(AF_INET, sip, &res4) == 1) {
				wreq.ip64 = (uint64_t)res4.s_addr;
			} else {
				wreq.ip64 = 0;
			}

			// Lookup hostname for this request (do not reflect raw Host header in error body)
			if (!webcfg.count(wreq.host)) {
				logger->log("Failed to find host '" + sanitize_log(wreq.host) + "'");
				obuf << "Status: 500\r\nContent-Type: text/plain\r\n"
				     << "Content-Length: 16\r\n\r\nUnknown hostname";
			} else {
				const web_t* wptr = &webcfg.at(wreq.host);
				std::string resp = process_req(&wreq, wptr);
				obuf << resp;
			}

			// Scrub plaintext password from memory
			auto pit = wreq.postvars.find("password");
			if (pit != wreq.postvars.end() && !pit->second.empty())
				secure_zero(&pit->second[0], pit->second.size());

			FCGX_Finish_r(req.get());
			req.reset();
		}
	}
};

volatile sig_atomic_t serving = 1;
void sighandler(int) {
	std::cerr << "Signal caught" << std::endl;
	// Just tweak a couple of vars really
	serving = 0;
	// Ask for CGI lib shutdown
	FCGX_ShutdownPending();
	// Close stdin so we stop accepting
	close(0);
}

int main(int argc, char **argv) {
	if (argc < 2) {
		std::cerr << "Usage: " << argv[0] << " file.conf" << std::endl;
		return 1;
	}

	config_t cfg;
	config_init(&cfg);
	if (!config_read_file(&cfg, argv[1]))
		RET_ERR("Error reading config file");

	// Read config vars
	config_lookup_int(&cfg, "nthreads", (int*)&nthreads);
	nthreads = std::max(nthreads, 1);
	// Number of auth attempts per IP per second
	unsigned auths_per_second = 2;
	config_lookup_int(&cfg, "auth_per_second", (int*)&auths_per_second);
	// Secret holds the server secret used to create cookies
	const char *secret;
	if (!config_lookup_string(&cfg, "secret", &secret) || std::strlen(secret) < 16)
		RET_ERR("'secret' missing or too short (minimum 16 characters required)");
	if (std::strcmp(secret, "some-random-string-that-is-relatively-long-used-for-cookie-minting") == 0)
		std::cerr << "WARNING: Using default example 'secret'! Please change it in production." << std::endl;

	const char *logpath = "";
	if (!config_lookup_string(&cfg, "log-path", &logpath))
		std::cerr << "'log-path' not specified" << std::endl;

	config_setting_t *webs_cfg = config_lookup(&cfg, "webs");
	if (!webs_cfg)
		RET_ERR("Missing 'webs' config array definition");
	int webscnt = config_setting_length(webs_cfg);
	if (!webscnt)
		RET_ERR("webscnt must be an array of 1 or more elements");

	for (int i = 0; i < webscnt; i++) {
		config_setting_t *webentry  = config_setting_get_elem(webs_cfg, i);
		config_setting_t *hostname  = config_setting_get_member(webentry, "hostname");
		config_setting_t *wtemplate = config_setting_get_member(webentry, "template");
		config_setting_t *totp_gens = config_setting_get_member(webentry, "totp_generations");
		config_setting_t *users_cfg = config_setting_lookup(webentry, "users");

		if (!webentry || !hostname || !wtemplate || !users_cfg)
			RET_ERR("hostname, template and users must be present in the web group");

		web_t wentry = {
			.webtemplate = config_setting_get_string(wtemplate),
			.totp_generations = !totp_gens ? TOTP_DEF_GENS : (unsigned)config_setting_get_int(totp_gens) };

		for (int j = 0; j < config_setting_length(users_cfg); j++) {
			config_setting_t *userentry = config_setting_get_elem(users_cfg, j);
			config_setting_t *path = config_setting_get_member(userentry, "path");
			config_setting_t *user = config_setting_get_member(userentry, "username");
			config_setting_t *pass = config_setting_get_member(userentry, "password");
			config_setting_t *totp = config_setting_get_member(userentry, "totp");
			config_setting_t *algo = config_setting_get_member(userentry, "algorithm");
			config_setting_t *digi = config_setting_get_member(userentry, "digits");
			config_setting_t *peri = config_setting_get_member(userentry, "period");
			config_setting_t *durt = config_setting_get_member(userentry, "duration");

			std::string algorithm = !algo ? TOTP_DEF_ALGO : config_setting_get_string(algo);
			int digits = !digi ? TOTP_DEF_DIGITS : config_setting_get_int(digi);
			int period = !peri ? TOTP_DEF_PERIOD : config_setting_get_int(peri);

			if (!user || !pass || !totp || !durt)
				RET_ERR("username, password, totp and duration must be present in the user group");
			if (digits < 6 || digits > 9)
				RET_ERR("digits must be between 6 and 9 (included)");
			if (config_setting_get_int(durt) <= 0)
				RET_ERR("duration must be bigger than zero");
			if (period <= 0)
				RET_ERR("period must be bigger than zero");
			if (!algnames.count(algorithm))
				RET_ERR("invalid algorithm specified");

			std::string user_path = "/";
			if (path) {
				const char *value = config_setting_get_string(path);
				if (!value)
					RET_ERR("'path' must be a string");
				user_path = value;
				if (!normalize_cookie_path(user_path))
					RET_ERR("invalid 'path': expected an absolute directory such as /admin");
			}

			std::string decoded_totp = b32dec(b32pad(config_setting_get_string(totp)));
			if (decoded_totp.empty())
				RET_ERR("invalid base32 totp secret");

			cred_t cred = {
				.username = config_setting_get_string(user),
				.password = config_setting_get_string(pass),
				.totp = decoded_totp,
				.sduration = (unsigned)config_setting_get_int(durt),
				.digits = (unsigned)digits,
				.period = (unsigned)period,
				.algorithm = algnames.at(algorithm),
				.path = user_path
			};

			wentry.users[user_path].push_back(cred);
		}

		webcfg[config_setting_get_string(hostname)] = wentry;
	}

	// Start FastCGI interface
	FCGX_Init();

	// Signal handling
	struct sigaction sa = {};
	sa.sa_handler = sighandler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sigaction(SIGINT, &sa, nullptr);
	sigaction(SIGTERM, &sa, nullptr);

	struct sigaction sa_ign = {};
	sa_ign.sa_handler = SIG_IGN;
	sigemptyset(&sa_ign.sa_mask);
	sigaction(SIGPIPE, &sa_ign, nullptr);

	// Start worker threads for this
	auto logger = std::make_unique<Logger>(logpath);
	RateLimiter globalrl(auths_per_second);
	TotpReplayCache replay_cache;
	ConcurrentQueue<std::unique_ptr<FCGX_Request>> reqqueue(1024);
	std::vector<std::unique_ptr<AuthenticationServer>> workers;
	for (int i = 0; i < nthreads; i++)
		workers.emplace_back(new AuthenticationServer(
			&reqqueue, secret, &globalrl, &replay_cache, logger.get(), webcfg));

	std::cerr << "All workers up, serving until SIGINT/SIGTERM" << std::endl;

	// Now keep ingesting incoming requests
	while (serving) {
		std::unique_ptr<FCGX_Request> request(new FCGX_Request());
		FCGX_InitRequest(request.get(), 0, 0);

		if (FCGX_Accept_r(request.get()) >= 0) {
			if (!reqqueue.try_push(std::move(request))) {
				fcgi_streambuf reqout(request->out);
				std::iostream obuf(&reqout);
				obuf << "Status: 503\r\nContent-Type: text/plain\r\n"
				     << "Content-Length: 19\r\n\r\nService Unavailable";
				FCGX_Finish_r(request.get());
			}
		}
	}

	std::cerr << "Signal caught! Starting shutdown" << std::endl;
	reqqueue.close();
	workers.clear();
	logger.reset();

	std::cerr << "All clear, service is down" << std::endl;
}
