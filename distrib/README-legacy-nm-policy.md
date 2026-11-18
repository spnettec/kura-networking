# Retaining the legacy active NetworkManager policy

Normal networking packages install code and templates without changing the host
network authority. A historical package shipped
`/etc/NetworkManager/conf.d/99-kura-nm.conf` as an ordinary payload. Omitting that
file in an upgrade would let dpkg delete the live policy before postinst.
The normal preinst rejects this unsafe direct transition.

For an existing installation, build a one-time conffile bridge from the exact
current normal deb in a disposable Linux Root packaging environment:

```sh
python3 distrib/build-legacy-nm-transition.py \
  --base-package /packages/kura-networking-normal.deb \
  --base-sha256 VERIFIED_NORMAL_ARCHIVE_SHA256 \
  --output /packages/transition
```

The builder checks the archive hash, Root payload, current hook/template source
and absence of an active NM payload. It adds that historical policy template as
a dpkg conffile, changes only the guarded preinst and package version, and emits
a receipt. The bridge version sorts immediately before its normal base version.
It cannot be installed fresh, downgrade a newer package or use a symlink,
hardlink, foreign-owned or writable policy/directory. It never reads Core keys
or snapshots, applies network configuration, or creates a diversion.

Review the existing policy and package state, retain their before observation,
then install the bridge with **`dpkg --force-confold --install`**. This explicit
option preserves the existing policy, including administrator modifications;
conflicting conffile options are rejected. Install the exact normal base deb
afterward. dpkg retains the now-obsolete conffile. Neither step reloads NM or
changes renderer, service, addresses or routes. The normal package still has no
active NM policy and remains suitable for a fresh install.

The preinst also records a protected installation mode under
`/var/lib/kura-networking/`. postinst uses that admission even when dpkg has no
old configured-version after a failed first configure. An upgrade or reinstall
therefore cannot initialize existing application flags again. Missing/corrupt
admission state fails closed; the package state is retained across removal.

When removing the current package, a protected local record identifies the
temporary block that disables the two application capability flags. Reinstall
withdraws that exact block and keeps the original settings and later site edits.
An upgrade preserves existing flags when there is no removal record. A modified
block and its record remain in place for review.

If either step fails, keep that original package intent and inspect its dpkg
state. Do not delete the policy, edit the dpkg database, force a configure version
or provision the gateway again. A known configure failure can continue via dpkg's
original configure operation.

Install the current normal package before removing a legacy installation. When
dpkg still tracks the NM path as a conffile, the current package records a
protected removal intent and uses a local diversion without renaming the active
file. The diversion points dpkg at a reserved, empty path in package state. Site
edits to the live file remain in place between removal and purge. Dpkg purge or
a normal reinstall releases the diversion when dpkg has dropped its old conffile
entry. An interrupted attempt retains the route while dpkg still owns the entry.
The installer refuses foreign diversions, unsafe site paths and an occupied
purge destination. Products already removed with an older package must first
install the current package before relying on these maintainer hooks.

This is a native migration building block. Running these commands is not
acceptance of the R017 product GUI workflow or a formal release.
