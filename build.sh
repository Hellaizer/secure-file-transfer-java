#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build/classes dist
javac --release 16 -encoding UTF-8 -d build/classes src/sft/*.java
for app in Client Server; do
  jar --create --file "dist/$app.jar" --main-class "sft.$app" -C build/classes .
done
