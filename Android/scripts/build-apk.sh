#!/data/data/com.termux/files/usr/bin/bash

set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
cd "$script_dir/.."

source scripts/termux-env.sh

case "${1:-}" in
    "")
        dev_keystore="${LATCHBOOK_DEV_KEYSTORE:-$(pwd)/signing/dev.keystore}"
        dev_password="latchbook-local-dev"
        mkdir -p "$(dirname "$dev_keystore")"
        if [ ! -f "$dev_keystore" ]; then
            keytool \
                -genkeypair \
                -keystore "$dev_keystore" \
                -storepass "$dev_password" \
                -alias androiddebugkey \
                -keypass "$dev_password" \
                -keyalg RSA \
                -keysize 4096 \
                -validity 10000 \
                -dname "CN=Latchbook Local Test,O=Latchbook,C=US"
            chmod 600 "$dev_keystore"
        fi
        export CARGO_APK_DEV_KEYSTORE="$dev_keystore"
        export CARGO_APK_DEV_KEYSTORE_PASSWORD="$dev_password"
        profile_arg=""
        output_profile="debug"
        ;;
    --release)
        if [ -z "${CARGO_APK_RELEASE_KEYSTORE:-}" ] \
            || [ -z "${CARGO_APK_RELEASE_KEYSTORE_PASSWORD:-}" ]
        then
            echo "Set CARGO_APK_RELEASE_KEYSTORE and CARGO_APK_RELEASE_KEYSTORE_PASSWORD first." >&2
            exit 1
        fi
        profile_arg="--release"
        output_profile="release"
        ;;
    *)
        echo "Usage: $0 [--release]" >&2
        exit 2
        ;;
esac

CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
CARGO_NET_GIT_FETCH_WITH_CLI=true \
cargo apk build $profile_arg --lib

echo "APK: $(pwd)/target/$output_profile/apk/latchbook.apk"
