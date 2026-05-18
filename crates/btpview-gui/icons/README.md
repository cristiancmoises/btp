# BTPView icons — placeholders

These files exist so `cargo tauri build` doesn't fail on missing
icon assets. They are **functional placeholders, not the final
brand**. They are minimal: a dark background with "BTP" in the
project's accent cyan.

## Files

| Path | Used by | Size |
|---|---|---|
| `32x32.png`          | Linux window icon (small) | 32×32 PNG |
| `128x128.png`        | Linux window icon (large) | 128×128 PNG |
| `128x128@2x.png`     | Linux HiDPI               | 256×256 PNG |
| `icon.png`           | Linux fallback            | 256×256 PNG |
| `icon-256.png`       | source for all derivations | 256×256 PNG |
| `icon.ico`           | Windows                   | multi-resolution ICO (16/32/48/64/128/256) |
| `icon.icns`          | macOS                     | currently a PNG renamed; replace before macOS bundling |

## Notes on `icon.icns`

The `.icns` here is actually a PNG with the `.icns` extension.
Tauri's Linux build accepts this; the macOS bundler will reject it
when you eventually build for macOS. To produce a proper `.icns`:

```sh
# On macOS
mkdir icon.iconset
sips -z 16 16     icon-256.png --out icon.iconset/icon_16x16.png
sips -z 32 32     icon-256.png --out icon.iconset/icon_16x16@2x.png
sips -z 32 32     icon-256.png --out icon.iconset/icon_32x32.png
sips -z 64 64     icon-256.png --out icon.iconset/icon_32x32@2x.png
sips -z 128 128   icon-256.png --out icon.iconset/icon_128x128.png
sips -z 256 256   icon-256.png --out icon.iconset/icon_128x128@2x.png
sips -z 256 256   icon-256.png --out icon.iconset/icon_256x256.png
sips -z 512 512   icon-256.png --out icon.iconset/icon_256x256@2x.png
iconutil -c icns icon.iconset

# On Linux, install png2icns from libicns-utils
sudo apt install icnsutils
png2icns icon.icns icon-256.png 128x128.png 32x32.png
```

## Replacing with the real brand

When the BTP project has a proper logo, drop the SVG at
`icon.svg` and regenerate everything from it. A sketch of the
intended logo:

- Dark navy background (`#0a0e14`)
- Hexagonal lattice motif (post-quantum / molecular hint)
- "BTP" wordmark in monospace, accent cyan (`#5fb3b3`)
- Subtle yellow highlight on the "T" crossbar (matches site)

There's no hurry — placeholders are fine for v0.1-pre.
