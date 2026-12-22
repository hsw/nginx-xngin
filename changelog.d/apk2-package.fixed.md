- **packaging**: the Alpine 3.22 `.apk` packages can be installed.
  `apk add --allow-untrusted` refused them with "BAD signature", because
  they lacked the checksums apk-tools 2 requires. The `dist` build now
  installs the packages for each distro's own nginx and runs `nginx -t`
  with them before it publishes them.
