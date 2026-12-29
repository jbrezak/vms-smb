# macicon -- a Finder icon for the server model "VMS"

smbd answers the Mac's AAPL query with a model string (`SMBD_MODEL`, default `VMS`). The Finder turns the string into the
server's icon; `VMS` is not a model Apple ships, so the Finder draws a generic one until the Mac is told what that name looks
like. This tool builds a tiny background-only app bundle that exports a type tagged `com.apple.device-model-code = VMS`,
with a VAX picture as its icon. The icon belongs to the **client**: every Mac that should show it needs it once.

`render_iconset.swift` fits any picture shape in the square and makes the white studio background transparent
(it does not lighten the picture; the cabinet is pale already).

```
tools/macicon/mkmodelicon.sh --install              # build ./build/VMSIcon.app, copy it to ~/Applications, register it
tools/macicon/mkmodelicon.sh -m MyModel --install   # another model name (it must be what SMBD_MODEL sends)
tools/macicon/mkmodelicon.sh --check                # register a temporary copy, ask Launch Services, unregister it again
tools/macicon/mkmodelicon.sh --uninstall            # unregister and remove ~/Applications/VMSIcon.app
```

After `--install`, unmount and mount the share again or `killall Finder`. Needs macOS with `swift`, `iconutil`, `plutil`.
Not checked here: that the Finder draws the picture (needs a Mac showing the server); `--check` only shows that Launch
Services resolves `VMS` to the bundle's type.

## The picture

`vax-11-750.jpg` is the left cabinet of the DEC VAX 11/750 photograph "VAX 11 750 in Trondheim (edited, no background)" on
Wikimedia Commons (https://commons.wikimedia.org/wiki/File:VAX_11_750_in_Trondheim_(edited,_no_background).jpg), by User:Arj,
from the collection of the NTNU future computer museum. Licence: **public domain** (no attribution required; given anyway).
The file here is the original cropped to that one cabinet (1050 x 1450 px, then scaled to 1300 px high); nothing else was
changed. To use another picture: `mkmodelicon.sh -s picture.png`.

`build/` (not part of the source tree) holds the generated `VMS.icns` and the bundle; `mkmodelicon.sh` recreates them (and the intermediate iconset, which is not kept).
