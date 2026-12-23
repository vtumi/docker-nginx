
TOTP based Nginx authentication
===============================

Based on the `ngx_http_auth_request_module` module.

What?
-----

This module allows you to gate a website/service behind an nginx webserver
(or proxy) and protect it using username/password and OTP code.
It is possible to configure multiple websites, users and passwords and OTP
code seeds too.

How!?
-----

First it is necessary to create a configuration for the authenticator service
itself. A config file can look like:


```
nthreads = 4;
secret = "some-random-string-that-is-relatively-long-used-for-cookie-minting";
webs = (
  {
    hostname = "someweb.example.com";
    template = "gradient";
    users = (
      {
        username = "user1";
        password = "bcryptpasswordhashgoeshere";
        totp = "base32otpsecretgoeshere";
        duration = 3600;
      },
      {
        username = "user2";
        password = "bcryptpasswordhashgoeshere";
        totp = "base32otpsecretgoeshere";
        duration = 3600;
        algorithm = "sha-512";
        digits = 6;
        period = 30;
      }
    );
  },
  {
    hostname = "anotherweb.com";
    template = "customtemplate";
    totp_generations = 2;
    users = (
      {
        username = "user2";
        password = "bcryptpasswordhashgoeshere";
        totp = "base32otpsecretgoeshere";
        duration = 7200;
        digits = 6;
        period = 30;
      }
    );
  }
);
```

Set `secret` to a private random string of at least 16 bytes and replace the
example value before deployment. Empty and shorter values prevent startup.
Use the same value on all replicas. Changing it invalidates existing sessions.

Each entry in `webs` must have a valid `hostname` which must match the hostname
for the vhost in the nginx configuration. Since the authenticator supports
HTML templates for the login website, they must be chosen using the `template`
variable (currently only one exists: "gradient").

Each web has a list of configured `users` with a `password`, `username` and a
`totp` secret (base32 encoded). Passwords must be stored as **bcrypt hashes**.
TOTP replay tracking is local to each running authentication process.

To generate a password hash:

```
htpasswd -nbBC 12 "" 'yourpassword' | cut -d: -f2
```

Use the same bcrypt cost for all users in a directory. The unknown-user check
uses the first account in that group as its timing reference.

Set `duration` to a positive number of seconds. A session can renew when less
than half of its lifetime remains. It expires at most four times `duration`
after the original login, including renewals.

Optionally the `digits` count and `period` (in seconds) can be specified, being
6 and 30 the respective defaults. The default hashing algorithm is SHA1 but can
be changed by specifying a new `algorithm` with possible values being "sha1",
"sha-256" and "sha-512".

The service can be run using this example systemd service:

```
[Unit]
Description=NGINX TOTP authenticator service
After=network.target

[Service]
User=root
Type=simple
ExecStart=/usr/bin/spawn-fcgi -u www-data -g www-data -s /var/www/totp_auth/sock -M 660 -n /usr/local/bin/totp_auth.bin /var/www/totp_auth/config.conf
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

In this example we use a local socket file for the fastcgi connection.


nginx config
------------

See [nginx.config.sample](nginx.config.sample) for
the Docker socket path and an example with custom login and logout URLs.

Each user may have a `path` such as `path = "/admin";`. Omitting the field
assigns the user to `/`. Use an absolute directory path without query strings,
fragments, escapes, whitespace or dot segments. A trailing slash is removed.
Invalid paths stop startup. The most specific directory wins, so credentials
for `/` cannot authorize `/admin` if a separate `/admin` group exists.

The same location handles `/auth`, `/login`, `/logout` and directory endpoints
such as `/admin/logout`. These suffixes are reserved for authentication.

```nginx
location ~ /(auth|login|logout)$ {
    include fastcgi_params;
    fastcgi_pass unix:/var/run/nginx-auth/sock;
}

location / {
    auth_request /auth;
    auth_request_set $auth_cookie $upstream_http_set_cookie;
    add_header Set-Cookie $auth_cookie;
    error_page 401 = @error401;
    root /path/to/website;
}

location @error401 {
    return 302 /login?follow_page=$scheme://$http_host$request_uri;
}
```

Directory rules apply to the original public path in `REQUEST_URI`, before
internal rewrites. Directory-specific accounts require a valid original URI.
Logout clears the cookie for the matching directory and returns to the
sibling login page.
