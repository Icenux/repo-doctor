#!/bin/sh
# After package install and upgrade (deb postinst, rpm %post): sets up the shared package source.
# The source files are not owned by the package (otherwise other apps from the same source would
# clash over the same path in dpkg): this script writes them, and only when they are missing.
# The key is always refreshed. It also removes the old standalone repo-doctor repository that the
# package used to add; its key disappears with the upgrade, so apt would report an error.
set -e
lib=/usr/lib/repo-doctor

if [ -d /etc/apt/sources.list.d ] && [ -f "$lib/icenux.asc" ]; then
    install -d /usr/share/keyrings
    install -m 644 "$lib/icenux.asc" /usr/share/keyrings/icenux.asc
    [ -e /etc/apt/sources.list.d/icenux.list ] ||
        install -m 644 "$lib/icenux.list" /etc/apt/sources.list.d/icenux.list
    # A source written before the move to the Icenux organization still points at the old address.
    sed -i 's#luquas95\.github\.io/icenux/#icenux.github.io/icenux/#g' /etc/apt/sources.list.d/icenux.list
    old=/etc/apt/sources.list.d/repo-doctor.list
    if [ -f "$old" ] && grep -q 'luquas95\.github\.io/repo-doctor/' "$old"; then
        rm -f "$old"
    fi
fi

if [ -d /etc/yum.repos.d ] && [ -f "$lib/icenux-rpm.asc" ]; then
    install -d /etc/pki/rpm-gpg
    install -m 644 "$lib/icenux-rpm.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-icenux
    [ -e /etc/yum.repos.d/icenux.repo ] ||
        install -m 644 "$lib/icenux.repo" /etc/yum.repos.d/icenux.repo
    # Same for a repo file written before the move to the Icenux organization.
    sed -i 's#luquas95\.github\.io/icenux/#icenux.github.io/icenux/#g' /etc/yum.repos.d/icenux.repo
    old=/etc/yum.repos.d/repo-doctor.repo
    if [ -f "$old" ] && grep -q 'luquas95\.github\.io/repo-doctor/' "$old"; then
        rm -f "$old"
    fi
fi
exit 0
