#!/bin/sh
# Virtual screen + window manager + browser access, then the application itself.
Xtigervnc :1 -geometry 900x600 -depth 24 -SecurityTypes None -localhost -AlwaysShared >/tmp/vnc.log 2>&1 &
export DISPLAY=:1
until [ -S /tmp/.X11-unix/X1 ]; do sleep 0.1; done
openbox >/dev/null 2>&1 &
websockify --web /usr/share/novnc 6080 localhost:5901 >/dev/null 2>&1 &
# exec: "docker stop" then reaches Java, which sends the quit message before it ends.
exec java -Duser.home=/shared -Xmx400m -Djava.library.path=/app/lib -cp classes ytt.Main --gateways /app/gateways.txt "$@"
