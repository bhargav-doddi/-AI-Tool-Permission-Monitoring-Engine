#!/bin/sh
set -eu

# Atomic, checksummed, no-clobber PostgreSQL WAL archive helper for archive_command.
# Usage: p072-archive-wal.sh <source_path> <wal_filename> <wal_archive_dir>

src="${1:-}"
fname="${2:-}"
archive_dir="${3:-/var/lib/project072/wal_archive}"

if [ -z "$src" ] || [ -z "$fname" ]; then
  echo "Usage: $0 <src_path> <wal_filename> [archive_dir]" >&2
  exit 1
fi

case "$fname" in
  *[!/A-Za-z0-9._-]*|*/*)
    echo "Refusing unsafe WAL filename: $fname" >&2
    exit 1
    ;;
esac

if ! printf '%s' "$fname" | grep -Eq '^([0-9A-F]{24}(\.[0-9A-F]{8}\.backup)?|[0-9A-F]{8}\.history)$'; then
  echo "Refusing unexpected WAL archive file pattern: $fname" >&2
  exit 1
fi

if [ ! -f "$src" ]; then
  echo "Source WAL file does not exist: $src" >&2
  exit 1
fi

if [ -L "$archive_dir" ] || [ ! -d "$archive_dir" ]; then
  echo "WAL archive directory is missing or symlink: $archive_dir" >&2
  exit 1
fi

dst="${archive_dir}/${fname}"
chk="${dst}.sha256"

if [ -e "$dst" ] || [ -L "$dst" ]; then
  if [ -f "$dst" ] && [ -f "$chk" ]; then
    src_sha=$(sha256sum "$src" | cut -d' ' -f1)
    dst_sha=$(sha256sum "$dst" | cut -d' ' -f1)
    chk_sha=$(cut -d' ' -f1 "$chk")
    if [ "$src_sha" = "$dst_sha" ] && [ "$dst_sha" = "$chk_sha" ]; then
      exit 0
    fi
  fi
  echo "Refusing to overwrite existing WAL archive entry: $fname" >&2
  exit 1
fi

tmp_dst="${archive_dir}/.tmp.${fname}.$$"
tmp_chk="${archive_dir}/.tmp.${fname}.$$.sha256"
cleanup() {
  rm -f "$tmp_dst" "$tmp_chk"
}
trap cleanup EXIT INT TERM

cp "$src" "$tmp_dst"
chmod 0640 "$tmp_dst"
sha256sum "$tmp_dst" | awk -v f="$fname" '{print $1 "  " f}' > "$tmp_chk"
chmod 0640 "$tmp_chk"
mv "$tmp_chk" "$chk"
mv "$tmp_dst" "$dst"
sync "$chk" "$dst" 2>/dev/null || true
trap - EXIT INT TERM
exit 0
