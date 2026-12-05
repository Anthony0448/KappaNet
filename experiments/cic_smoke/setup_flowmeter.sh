#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo 'The pinned Java extractor needs x86-64 Linux. Use an x86-64 WSL or Colab runtime.' >&2
    exit 1
fi
for tool in git curl mvn; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done

commit=98a5ebad0df579cc8b43eedd3421b3ae87699901
work="$PWD/.flowmeter"
if [[ -e $work/ready ]]; then
    echo "CICFlowMeter is ready in $work"
    exit 0
fi
stage=$(mktemp -d "$PWD/.flowmeter_build_XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
jdk_file=OpenJDK8U-jdk_x64_linux_hotspot_8u514b01.tar.gz
jdk_sha=27eda854481d20806d918b30cdd417c6bed4fd15882e24f3595dc8ae7fb5d095
curl -fLsS --retry 2 -o "$stage/$jdk_file" \
    "https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u514-b01/$jdk_file"
(cd "$stage" && printf '%s  %s\n' "$jdk_sha" "$jdk_file" | sha256sum -c -)
mkdir "$stage/jdk"
tar -xzf "$stage/$jdk_file" --strip-components=1 -C "$stage/jdk"
rm "$stage/$jdk_file"

source_dir="$stage/source"
git init -q "$source_dir"
git -C "$source_dir" fetch --depth=1 https://github.com/ahlashkari/CICFlowMeter.git "$commit"
git -C "$source_dir" checkout -q --detach FETCH_HEAD
native="$source_dir/jnetpcap/linux/jnetpcap-1.4.r1425"
export JAVA_HOME="$stage/jdk"
export PATH="$JAVA_HOME/bin:$PATH"
(
    cd "$source_dir"
    mvn -B "-Dmaven.repo.local=$stage/maven" \
        org.apache.maven.plugins:maven-install-plugin:3.1.3:install-file \
        "-Dfile=$native/jnetpcap.jar" -DgroupId=org.jnetpcap -DartifactId=jnetpcap \
        -Dversion=1.4.1 -Dpackaging=jar
    mvn -B "-Dmaven.repo.local=$stage/maven" -DskipTests package
)
mkdir "$stage/native"
cp "$native/"*.so "$stage/native/"
cp "$source_dir/target/CICFlowMeterV3-0.0.4-SNAPSHOT.jar" "$stage/flowmeter.jar"
printf '%s\n' "$commit" > "$stage/ready"
rm -rf "$stage/maven" "$source_dir"
mv -T "$stage" "$work"
trap - EXIT
echo "CICFlowMeter is ready in $work"
