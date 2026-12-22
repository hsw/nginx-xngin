- **packaging**: the Alpine 3.22 `.apk` packages can be installed.
  `apk add --allow-untrusted` refused them with "BAD signature", because
  they lacked the checksums apk-tools 2 requires. The `dist` build now
  installs the packages for each distro's own nginx and runs `nginx -t`
  with them before it publishes them.
- **packaging**: the Alpine stream fingerprint package now depends on
  `nginx-mod-stream`. Without that package installed, nginx refused to
  start ("ngx_stream_add_variable: symbol not found").
- **packaging**: the `.apk` packages for Alpine 3.23 and later carried
  only the last of their dependencies. They now require the nginx version
  they were built for, and `nginx-mod-xngin` conflicts with both
  fingerprint packages instead of only the stream one.
