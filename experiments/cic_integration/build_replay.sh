#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo 'Usage: bash build_replay.sh PINNED_CICFLOWMETER_CHECKOUT NEW_BUILD_DIRECTORY' >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
upstream=$(cd "$1" && pwd)
commit=98a5ebad0df579cc8b43eedd3421b3ae87699901
if [[ $(git -C "$upstream" rev-parse HEAD) != "$commit" ||
      -n $(git -C "$upstream" status --porcelain) ]]; then
    echo 'Expected a clean checkout of the pinned Java CICFlowMeter source' >&2
    exit 1
fi
mkdir "$2"
build=$(cd "$2" && pwd)
mkdir "$build/classes" "$build/lib"
maven=https://repo.maven.apache.org/maven2
dependencies=(
    org/apache/commons/commons-math3/3.5/commons-math3-3.5.jar
    org/apache/commons/commons-lang3/3.6/commons-lang3-3.6.jar
    org/slf4j/slf4j-api/1.7.25/slf4j-api-1.7.25.jar
    org/apache/tika/tika-core/1.17/tika-core-1.17.jar
)
for dependency in "${dependencies[@]}"; do
    curl -fsSL --max-time 30 "$maven/$dependency" -o "$build/lib/${dependency##*/}"
done
native_jar="$upstream/jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar"
sources="$upstream/src/main/java/cic/cs/unb/ca/jnetpcap"
javac --release 17 -cp "$build/lib/*:$native_jar" -d "$build/classes" \
    "$sources"/{BasicFlow,BasicPacketInfo,DateFormatter,FlowFeature,FlowGenerator,IdGenerator,Utils}.java \
    "$sources/worker/FlowGenListener.java" "$here/ReplayTcp.java"
printf '%s\n' "$build/classes:$build/lib/*:$native_jar"
