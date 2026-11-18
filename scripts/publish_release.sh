#!/bin/sh
# Publish the built disk image and its checksum. Source is pushed separately.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
APP_NAME=${APP_NAME:-广东电力USBKey助手}
VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PROJECT_DIR/app/Info.plist")
REPOSITORY=$(/usr/libexec/PlistBuddy -c 'Print :GitHubUpdateRepository' "$PROJECT_DIR/app/Info.plist")
NOTES_FILE=${1:?Usage: scripts/publish_release.sh /path/to/release-notes.md}
DMG="$PROJECT_DIR/dist/$APP_NAME-$VERSION-apple-silicon.dmg"
test -f "$NOTES_FILE"
test -f "$DMG"
test -f "$DMG.sha256"
(
    cd "$PROJECT_DIR/dist"
    /usr/bin/shasum -a 256 -c "$(basename "$DMG").sha256"
)
# GitHub normalizes non-ASCII asset names, so publish predictable ASCII names.
UPLOAD_DIR="$PROJECT_DIR/build/github-release-$VERSION"
/bin/mkdir -p "$UPLOAD_DIR"
ASSETS=""
add_asset() {
    SOURCE=$1
    NAME=$2
    /bin/cp "$SOURCE" "$UPLOAD_DIR/$NAME"
    (
        cd "$UPLOAD_DIR"
        /usr/bin/shasum -a 256 "$NAME" > "$NAME.sha256"
    )
    ASSETS="$ASSETS $UPLOAD_DIR/$NAME $UPLOAD_DIR/$NAME.sha256"
    echo "Asset: $NAME ($(/usr/bin/stat -f %z "$SOURCE") bytes)"
}
add_asset "$DMG" "USBKeyAssistant-$VERSION-apple-silicon.dmg"
# shellcheck disable=SC2086
gh release create "v$VERSION" $ASSETS \
    --repo "$REPOSITORY" --target main --title "USBKey 助手 v$VERSION" \
    --notes-file "$NOTES_FILE" --draft
# Only expose the release after all installer assets have finished uploading.
gh release edit "v$VERSION" --repo "$REPOSITORY" --draft=false --latest
