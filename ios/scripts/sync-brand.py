# /// script
# requires-python = ">=3.10"
# dependencies = ["fonttools[woff]==4.69.1", "cairosvg==2.9.1", "pillow==13.0.0"]
# ///
import argparse
from io import BytesIO
from pathlib import Path

import cairosvg
from fontTools.ttLib import TTFont
from PIL import Image

FONTS = ("barlow-400", "barlow-600", "barlow-condensed-700", "barlow-condensed-800", "martian-mono")


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert canonical Keyflap brand assets for iOS.")
    parser.add_argument("brand", type=Path, help="The directory that contains fonts/ and logo/.")
    source = parser.parse_args().brand
    host = Path(__file__).resolve().parents[1] / "AppHost"
    fonts = host / "Fonts"
    fonts.mkdir(exist_ok=True)
    for name in FONTS:
        with TTFont(source / "fonts" / f"{name}.woff2", recalcTimestamp=False) as font:
            font.flavor = None
            font.save(fonts / f"{name}.ttf")
    for name in ("OFL-Barlow.txt", "OFL-MartianMono.txt"):
        text = (source / "fonts" / name).read_text(encoding="utf-8")
        (fonts / name).write_text("\n".join(line.rstrip() for line in text.splitlines()) + "\n", encoding="utf-8")

    logo = source / "logo"
    cairosvg.svg2png(url=str(logo / "keyflap-mark.svg"), write_to=str(host / "KeyflapMark.png"),
                     output_width=144, output_height=144)
    data = cairosvg.svg2png(url=str(logo / "keyflap-icon-on-blue.svg"), output_width=1024, output_height=1024)
    with Image.open(BytesIO(data)) as png:
        if png.convert("RGBA").getchannel("A").getextrema() != (255, 255):
            raise ValueError("The iOS AppIcon must be opaque.")
        png.convert("RGB").save(host / "Assets.xcassets" / "AppIcon.appiconset" / "AppIcon.png")


if __name__ == "__main__":
    main()
