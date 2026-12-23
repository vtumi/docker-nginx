#ifndef __UTIL__HH__
#define __UTIL__HH__

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

static const char hexcharset[] = "0123456789abcdef";
static std::string hexencode(const std::string& s) {
	std::string ret;
	ret.reserve(s.size() * 2);
	for (unsigned char c : s) {
		ret.push_back(hexcharset[(c >> 4) & 15]);
		ret.push_back(hexcharset[c & 15]);
	}
	return ret;
}

static bool is_hex_char(char c) {
	return (c >= '0' && c <= '9') ||
	       (c >= 'a' && c <= 'f') ||
	       (c >= 'A' && c <= 'F');
}

static unsigned char hexdec(char c) {
	if (c >= '0' && c <= '9')
		return (unsigned char)(c - '0');
	else if (c >= 'a' && c <= 'f')
		return (unsigned char)(c - 'a' + 10);
	else if (c >= 'A' && c <= 'F')
		return (unsigned char)(c - 'A' + 10);
	return 0;
}

static std::string hexdecode(const std::string& s) {
	if (s.size() & 1)
		return {};
	std::string ret;
	ret.reserve(s.size() / 2);
	for (unsigned i = 0; i < s.size(); i += 2) {
		if (!is_hex_char(s[i]) || !is_hex_char(s[i + 1]))
			return {};
		ret.push_back((char)((hexdec(s[i]) << 4) | hexdec(s[i + 1])));
	}
	return ret;
}

static std::string b32pad(std::string s) {
	unsigned pn = (8 - (s.size() & 7)) & 7;
	while (pn--)
		s.push_back('=');
	return s;
}

static std::string b32dec(std::string s) {
	std::string ret;
	uint64_t ac = 0;
	for (unsigned i = 0; i < s.size(); i++) {
		ac <<= 5;
		char ch = toupper((unsigned char)s[i]);
		if (ch >= 'A' && ch <= 'Z')
			ac |= ch - 'A';
		else if (ch >= '2' && ch <= '7')
			ac |= ch - '2' + 26;
		else if (ch != '=')
			return {};

		if ((i & 7) == 7) {
			for (unsigned j = 0; j < 5; j++)
				ret.push_back((ac >> ((4 - j) * 8)) & 255);
		}
	}
	// If padded correctly we just need to shave some bytes from end
	if (!s.empty()) {
		static const uint8_t ptab[8] = {0, 1, 1, 2, 3, 3, 4, 4};
		size_t pos = s.find_last_not_of('=');
		if (pos == std::string::npos)
			return {};
		size_t l = pos + 1;
		size_t extra = ptab[(s.size() - l) & 7];
		if (extra >= ret.size())
			return {};
		ret = ret.substr(0, ret.size() - extra);
	}
	return ret;
}

static std::string trim(const std::string &s) {
	auto ps = s.find_first_not_of(" \t");
	if (ps == std::string::npos)
		return {};
	auto pe = s.find_last_not_of(" \t");
	return s.substr(ps, pe + 1 - ps);
}

static std::string urldec(const std::string &s, bool plus_as_space = true) {
	std::string ret;
	ret.reserve(s.size());
	for (unsigned i = 0; i < s.size(); i++) {
		if (s[i] == '%' && i + 2 < s.size() && is_hex_char(s[i + 1]) && is_hex_char(s[i + 2])) {
			ret.push_back((char)((hexdec(s[i + 1]) << 4) | hexdec(s[i + 2])));
			i += 2;
		} else if (plus_as_space && s[i] == '+') {
			ret.push_back(' ');
		} else {
			ret.push_back(s[i]);
		}
	}
	return ret;
}

// Browsers may send both a site cookie and a more specific directory cookie.
static std::vector<std::string> auth_tokens(const std::string& jar) {
	std::vector<std::string> tokens;
	size_t p = 0;
	while (p < jar.size()) {
		size_t end = jar.find(';', p);
		std::string item = jar.substr(p, end - p);
		size_t eq = item.find('=');
		if (eq != std::string::npos && trim(item.substr(0, eq)) == "authentication-token")
			tokens.push_back(trim(item.substr(eq + 1)));
		if (end == std::string::npos)
			break;
		p = end + 1;
	}
	return tokens;
}

static std::unordered_map<std::string, std::string> parse_vars(const std::string& body, bool form = true) {
	std::unordered_map<std::string, std::string> vars;
	size_t p = 0;
	while (1) {
		size_t pe = body.find('&', p);
		std::string curv = pe != std::string::npos ? body.substr(p, pe - p) : body.substr(p);
		size_t peq = curv.find('=');
		if (peq != std::string::npos)
			vars[urldec(curv.substr(0, peq), form)] = urldec(curv.substr(peq + 1), form);
		if (pe == std::string::npos)
			break;
		p = pe + 1;
	}

	return vars;
}

// In the Nginx examples the entire raw request URI follows this single key.
// Preserve embedded delimiters and escapes until the browser posts the form.
static std::string query_redirect(const std::string& query) {
	const std::string key = "follow_page=";
	if (query.compare(0, key.size(), key) == 0) {
		std::string target = query.substr(key.size());
		if (target.compare(0, 1, "/") == 0 || target.compare(0, 8, "https://") == 0 ||
		    target.compare(0, 7, "http://") == 0)
			return target;
	}
	return parse_vars(query, false)["follow_page"];
}

static std::string stripnl(const std::string &s) {
	std::string ret;
	ret.reserve(s.size());
	for (unsigned char c : s)
		if (c >= 0x20 && c != 0x7f)
			ret.push_back((char)c);
	return ret;
}

static std::string html_escape(const std::string &s) {
	std::string ret;
	ret.reserve(s.size());
	for (unsigned char c : s) {
		switch (c) {
			case '&':  ret += "&amp;";  break;
			case '<':  ret += "&lt;";   break;
			case '>':  ret += "&gt;";   break;
			case '"':  ret += "&quot;"; break;
			case '\'': ret += "&#39;";  break;
			default:
				if (c >= 0x20 && c != 0x7f)
					ret.push_back((char)c);
				break;
		}
	}
	return ret;
}

static std::string to_lower_ascii(const std::string& s) {
	std::string ret;
	ret.reserve(s.size());
	for (unsigned char c : s)
		ret.push_back((char)tolower(c));
	return ret;
}

// Prevents Open Redirect: permits only same-origin http(s) URLs or single-slash relative paths.
static std::string sanitize_redirect(const std::string& raw_url, const std::string& req_host, const std::string& fallback) {
	std::string url = stripnl(trim(raw_url));
	if (url.empty())
		return fallback;

	// Relative path: must start with single '/' and not '//' or '/\'
	if (url[0] == '/') {
		if (url.size() >= 2 && (url[1] == '/' || url[1] == '\\'))
			return fallback;
		return url;
	}

	// Absolute URL: allow only http:// or https:// matching current req_host exactly
	std::string lower = to_lower_ascii(url);
	size_t scheme_len = 0;
	if (lower.compare(0, 8, "https://") == 0)
		scheme_len = 8;
	else if (lower.compare(0, 7, "http://") == 0)
		scheme_len = 7;
	else
		return fallback;

	size_t auth_end = url.find_first_of("/?#\\", scheme_len);
	std::string authority = (auth_end == std::string::npos)
	                        ? url.substr(scheme_len)
	                        : url.substr(scheme_len, auth_end - scheme_len);

	// Reject userinfo '@' tricks (e.g. https://host@evil.com) or backslashes
	if (authority.empty() || authority.find('@') != std::string::npos)
		return fallback;
	if (auth_end != std::string::npos && url[auth_end] == '\\')
		return fallback;

	if (!req_host.empty() && to_lower_ascii(authority) == to_lower_ascii(req_host))
		return url;

	return fallback;
}

// Configured prefixes are also serialized into the cookie and its Path attribute.
static bool normalize_cookie_path(std::string& path) {
	if (path.empty() || path.front() != '/' || path.find("//") != std::string::npos ||
	    path.find_first_of(":;?#\\%") != std::string::npos)
		return false;
	for (unsigned char c : path)
		if (c <= 0x20 || c == 0x7f)
			return false;
	std::string segments = path + "/";
	if (segments.find("/./") != std::string::npos || segments.find("/../") != std::string::npos)
		return false;
	if (path.size() > 1 && path.back() == '/')
		path.pop_back();
	return true;
}

// REQUEST_URI is the original client URI, including on an auth subrequest.
// Decode the path once, preserving '+' and keeping encoded delimiters out of
// query parsing. Return an empty path on malformed or ambiguous input.
static std::string normalized_request_path(const std::string& uri) {
	if (uri.empty() || uri.front() != '/')
		return {};
	std::string raw = uri.substr(0, uri.find_first_of("?#"));
	for (size_t i = 0; i < raw.size(); ++i) {
		if (raw[i] == '%') {
			if (i + 2 >= raw.size() || !is_hex_char(raw[i + 1]) || !is_hex_char(raw[i + 2]))
				return {};
			i += 2;
		}
	}
	std::string path = urldec(raw, false);
	for (unsigned char c : path)
		if (c < 0x20 || c == 0x7f || c == '\\')
			return {};

	// Match the default Nginx slash merging and dot-segment handling.
	std::string result;
	size_t pos = 1;
	while (pos < path.size()) {
		size_t end = path.find('/', pos);
		std::string part = path.substr(pos, end - pos);
		if (part == "..") {
			if (result.empty())
				return {};
			result.resize(result.rfind('/'));
		} else if (!part.empty() && part != ".") {
			result += "/";
			result += part;
		}
		if (end == std::string::npos)
			break;
		pos = end + 1;
	}
	return result.empty() ? "/" : result;
}

// Preserve the public directory when a legacy rewrite maps it to /login or
// /logout. Keep escapes intact for the Location header.
static std::string endpoint_directory(const std::string& request_uri, const std::string& document_uri) {
	const std::string endpoint = document_uri.substr(document_uri.rfind('/'));
	std::string path = request_uri.substr(0, request_uri.find_first_of("?#"));
	if (path.empty() || path.front() != '/' || path.size() < endpoint.size() ||
	    path.compare(path.size() - endpoint.size(), endpoint.size(), endpoint) != 0)
		path = document_uri;
	return sanitize_redirect(path.substr(0, path.size() - endpoint.size() + 1), "", "/");
}

// Called only for a sanitized redirect. Never use the redirect to authorize a request.
static std::string redirect_path(const std::string& url) {
	std::string path = url.substr(0, url.find_first_of("?#"));
	if (path.empty() || path.front() == '/')
		return normalized_request_path(path);
	size_t start = path.find('/', path.find("://") + 3);
	return start == std::string::npos ? "/" : normalized_request_path(path.substr(start));
}

// Prefixes have already been normalized at configuration time.
template<typename Groups>
static std::string matching_path(const Groups& groups, const std::string& path) {
	if (path.empty() || path.front() != '/')
		return {};
	std::string best;
	for (const auto& group : groups) {
		const std::string& prefix = group.first;
		if (prefix.size() > best.size() && path.compare(0, prefix.size(), prefix) == 0 &&
		    (prefix == "/" || path.size() == prefix.size() || path[prefix.size()] == '/'))
			best = prefix;
	}
	return best;
}

static bool parse_totp_digits(const std::string& s, unsigned expected_digits, unsigned& out) {
	if (s.size() != expected_digits)
		return false;
	uint64_t val = 0;
	for (unsigned char c : s) {
		if (c < '0' || c > '9')
			return false;
		val = val * 10 + (unsigned)(c - '0');
	}
	out = (unsigned)val;
	return true;
}

static bool parse_uint64_strict(const std::string& s, uint64_t& out) {
	if (s.empty() || s.size() > 20)
		return false;
	uint64_t val = 0;
	for (unsigned char c : s) {
		if (c < '0' || c > '9')
			return false;
		unsigned digit = c - '0';
		if (val > (UINT64_MAX - digit) / 10)
			return false;
		val = val * 10 + digit;
	}
	out = val;
	return true;
}

static std::string sanitize_log(const std::string& s, size_t max_len = 256) {
	std::string ret;
	ret.reserve(std::min(s.size(), max_len));
	for (unsigned char c : s) {
		if (ret.size() >= max_len)
			break;
		if (c >= 0x20 && c != 0x7f)
			ret.push_back((char)c);
		else
			ret.push_back(' ');
	}
	return ret;
}

static bool ends_with(std::string const &str, std::string const &suffix) {
	return str.size() >= suffix.size() &&
	       str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

#endif
