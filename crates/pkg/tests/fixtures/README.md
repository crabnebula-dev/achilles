Fixtures for `../real_packages.rs`. All contents are synthetic.

- `achilles-fixture_1.0.0_all.deb`: a `.deb` written by `dpkg-deb` 1.23.12, so
  the ar reader is tested against an archive this repo did not write. It holds
  `usr/bin/hello`, the symlink `usr/bin/hi -> hello` and
  `usr/share/doc/achilles-fixture/README`. Rebuild it with `make-deb.sh`.
