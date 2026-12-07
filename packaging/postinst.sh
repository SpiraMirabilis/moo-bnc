# Shared by the .deb postinst and the .rpm %post script.
if ! getent passwd mbnc >/dev/null; then
    useradd --system --user-group --home-dir /var/lib/mbnc --no-create-home \
        --shell /usr/sbin/nologin --comment "mbnc bouncer" mbnc
fi
install -d -m 0750 -o root -g mbnc /etc/mbnc
install -d -m 0700 -o mbnc -g mbnc /var/lib/mbnc
if [ -f /etc/mbnc/mbnc.toml ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl try-restart mbnc.service >/dev/null 2>&1 || true
else
    echo
    echo "mbnc is installed. Set it up and start it with:"
    echo "    sudo mbnc setup      (choose \"This whole machine\")"
    echo
fi
