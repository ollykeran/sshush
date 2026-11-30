#!/usr/bin/env bash
# Takes the pictures of the Windows tray for the README (demos/tray), and from
# them makes the Microsoft Store's screenshots, trailer and art (build/store).
# Run it with `just demo-tray [version]`, in Git Bash on Windows with Go and
# ffmpeg. It does not touch a tray or an agent that is running: see
# TestDemoShots in internal/tray/demo_windows_test.go.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="${1:-dev}"
work=build/demo-tray
store=build/store
ldflags="-X github.com/ollykeran/sshush/internal/version.Version=$version"
rm -rf "$work" "$store"
mkdir -p "$work/bin" demos/tray "$store/screenshots" "$store/trailer"

go build -ldflags "$ldflags" -o "$work/bin/" ./cmd/sshush ./cmd/sshushd
# The tray's manifest and icon, without which its controls are Windows 95's.
syso=internal/tray/zz_demo_windows_amd64.syso
trap 'rm -f "$syso"' EXIT
cp cmd/sshush-tray/rsrc_windows_amd64.syso "$syso"
# Named as sshush's programs are: the agent shows its log to no others.
go test -c -ldflags "$ldflags" -o "$work/bin/sshush-demo.exe" ./internal/tray
SSHUSH_DEMO_SHOTS="$(cygpath -w "$PWD/$work/shots")" SSHUSH_DEMO_BIN="$(cygpath -w "$PWD/$work/bin")" \
  "$work/bin/sshush-demo.exe" -test.run '^TestDemoShots$' -test.timeout 120s

ff() { ffmpeg -nostdin -hide_banner -loglevel error -y "$@"; }
shots="$work/shots"

# README: without the line Windows would draw around the window.
for f in dark/keys dark/activity dark/approval light/vault; do
  ff -i "$shots/$f.png" -vf 'crop=iw-2:ih-2:1:0' "demos/tray/$(basename "$f").png"
done
ff -loop 1 -t 2.5 -i "$shots/dark/keys.png" -loop 1 -t 2.5 -i "$shots/dark/vault.png" \
  -loop 1 -t 2.5 -i "$shots/dark/activity.png" -loop 1 -t 2.5 -i "$shots/dark/known-hosts.png" \
  -loop 1 -t 2.5 -i "$shots/dark/settings.png" -filter_complex \
  '[0][1][2][3][4]concat=n=5,crop=iw-2:ih-2:1:0,fps=2,split[a][b];[a]palettegen=max_colors=128[p];[b][p]paletteuse=dither=none' \
  demos/tray.gif

# Store: each on a 1920x1080 card, with a caption.
font='C\:/Windows/Fonts/seguisb.ttf'
card() { # name, background, text colour, scale, picture, caption
  printf '%s' "$6" >"$work/caption.txt"
  ff -f lavfi -i "color=c=$2:s=1920x1080" -i "$shots/$5.png" -filter_complex \
    "[1]crop=iw-2:ih-2:1:0,scale=iw*$4:-1:flags=lanczos[w];[0][w]overlay=(W-w)/2:180+(860-h)/2,drawtext=fontfile='$font':textfile=$work/caption.txt:fontsize=56:fontcolor=$3:x=(w-text_w)/2:y=62" \
    -frames:v 1 "$store/screenshots/$1.png"
}
dark=0x101116 light=0xE4E8F0
card 1-keys       $dark  white    1 dark-wide/keys      'Your agent and its keys, one click from the taskbar'
card 2-approval   $dark  white    2 dark/approval       'Know which program wants your key, and say no'
card 3-activity   $dark  white    1 dark-wide/activity  'See what used which key, as it happens'
card 4-vault      $light 0x101116 1 light-wide/vault    'An encrypted vault, with auto-lock and Windows Hello'
card 5-known-hosts $light 0x101116 1 light-wide/known-hosts 'Tidy known_hosts without an editor'
card 6-settings   $dark  white    1 dark-wide/settings  'OpenSSH, PuTTY, Git Bash and WSL, from one agent'

# The trailer: the cards, 5 seconds each, with half a second between two. The
# Store wants a sound track, so it has a silent one.
inputs=() graph='' last='0:v' n=0
for f in "$store"/screenshots/*.png; do
  inputs+=(-loop 1 -framerate 30 -t 5 -i "$f")
  if [ "$n" -gt 0 ]; then
    graph+="[$last][$n:v]xfade=transition=fade:duration=0.5:offset=$(awk "BEGIN{print $n*4.5}")[v$n];"
    last="v$n"
  fi
  n=$((n + 1))
done
ff "${inputs[@]}" -f lavfi -i anullsrc=r=48000:cl=stereo -filter_complex "${graph}[$last]format=yuv420p[out]" \
  -map '[out]' -map "$n:a" -shortest -c:v libx264 -profile:v high -crf 16 -r 30 -c:a aac -b:a 192k -movflags +faststart \
  "$store/trailer/trailer.mp4"
cp "$store/screenshots/1-keys.png" "$store/trailer/thumbnail.png"
# The hero art, which the Store shows no trailer without, may have no text.
ff -f lavfi -i "gradients=s=1920x1080:c0=0x101116:c1=0x16345c:x0=0:y0=0:x1=1920:y1=1080:n=2" \
  -i packaging/msix/Assets/Square150x150Logo.png -filter_complex \
  '[1]scale=300:-1:flags=lanczos[l];[0][l]overlay=(W-w)/2:(H-h)/2' -frames:v 1 "$store/trailer/hero.png"
echo "README: demos/tray.gif, demos/tray/    Store: $store/"
