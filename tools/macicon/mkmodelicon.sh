#!/bin/sh
# mkmodelicon.sh -- a macOS "device model" icon for the SMB server (docs/smbd.md, "A custom Finder icon").
#
# Builds VMS.icns from a picture (default vax-11-750.jpg, a public-domain photograph of a VAX; see README.md) and a
# small background-only app bundle whose Info.plist EXPORTS a type with the tag com.apple.device-model-code = <model>.
# macOS Launch Services then resolves the model string the server sends (SMBD_MODEL; default VMS) to that type and its
# icon, the way it does for the models in CoreTypes.bundle.  Nothing is run from the bundle.
#
#   mkmodelicon.sh [-m MODEL] [-s source.jpg] [-o outdir] [--install | --check | --uninstall]
#
#   (no option)   build outdir/VMSIcon.app (default outdir: ./build)
#   --install     also copy it to ~/Applications and register it (lsregister -f)
#   --check       register the built bundle from outdir, ask Launch Services what MODEL resolves to, unregister it
#   --uninstall   unregister and remove ~/Applications/VMSIcon.app
set -eu
here=$(cd "$(dirname "$0")" && pwd)
model="VMS"; src="$here/vax-11-750.jpg"; out="$here/build"; action=build
while [ $# -gt 0 ]; do
  case "$1" in
    -m) model=$2; shift 2 ;;
    -s) src=$2; shift 2 ;;
    -o) out=$2; shift 2 ;;
    --install) action=install; shift ;;
    --check) action=check; shift ;;
    --uninstall) action=uninstall; shift ;;
    *) echo "usage: $0 [-m MODEL] [-s source.jpg] [-o outdir] [--install|--check|--uninstall]" >&2; exit 2 ;;
  esac
done
lsreg=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
app=VMSIcon.app
inst="$HOME/Applications/$app"

if [ "$action" = uninstall ]; then
  [ -d "$inst" ] && "$lsreg" -u "$inst" && rm -rf "$inst"
  echo "removed $inst"; exit 0
fi

mkdir -p "$out"
set=$out/VMS.iconset
rm -rf "$set" "$out/$app"; mkdir -p "$set"
swift "$here/render_iconset.swift" "$src" "$set"
iconutil -c icns "$set" -o "$out/VMS.icns"
mkdir -p "$out/$app/Contents/Resources" "$out/$app/Contents/MacOS"
cp "$out/VMS.icns" "$out/$app/Contents/Resources/"
printf '#!/bin/sh\nexit 0\n' > "$out/$app/Contents/MacOS/VMSIcon"
chmod +x "$out/$app/Contents/MacOS/VMSIcon"
cat > "$out/$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>org.smbvms.smbd.modelicon</string>
  <key>CFBundleName</key><string>VMSIcon</string>
  <key>CFBundleExecutable</key><string>VMSIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSBackgroundOnly</key><true/>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeIdentifier</key><string>org.smbvms.smbd.server</string>
      <key>UTTypeDescription</key><string>OpenVMS server</string>
      <key>UTTypeConformsTo</key><array><string>com.apple.mac.rackmount</string></array>
      <key>UTTypeIcons</key><dict><key>UTTypeIconFile</key><string>VMS.icns</string></dict>
      <key>UTTypeTagSpecification</key>
      <dict><key>com.apple.device-model-code</key><array><string>$model</string></array></dict>
    </dict>
  </array>
</dict>
</plist>
PLIST
plutil -lint "$out/$app/Contents/Info.plist"
echo "built $out/$app (model \"$model\")"

case "$action" in
  install)
    mkdir -p "$HOME/Applications"; rm -rf "$inst"; cp -R "$out/$app" "$inst"
    "$lsreg" -f "$inst"
    echo "registered $inst: unmount and mount the share again, or restart the Finder (killall Finder)" ;;
  check)
    "$lsreg" -f "$out/$app"
    swift - "$model" <<'SWIFT'
import UniformTypeIdentifiers
let m = CommandLine.arguments[1]
let t = UTType(tag: m, tagClass: UTTagClass(rawValue: "com.apple.device-model-code"), conformingTo: nil)
print("model \(m) ->", t?.identifier ?? "(no type)", "|", t?.localizedDescription ?? "")
SWIFT
    "$lsreg" -u "$out/$app" ;;
esac
