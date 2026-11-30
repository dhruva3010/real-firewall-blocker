import sys
from PIL import Image, ImageDraw
S = 1024
out = sys.argv[1]

def make():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Rounded-square background, vertical blue gradient.
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    top, bot = (37, 99, 175), (18, 52, 110)
    for y in range(S):
        t = y / (S - 1)
        gd.line([(0, y), (S, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(top, bot)) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([24, 24, S - 24, S - 24], radius=210, fill=255)
    img.paste(grad, (0, 0), mask)
    # Shield.
    cx = S // 2
    shield = [(cx, 150), (cx + 330, 255), (cx + 330, 520), (cx + 250, 700), (cx, 880),
              (cx - 250, 700), (cx - 330, 520), (cx - 330, 255)]
    smask = Image.new("L", (S, S), 0)
    sd = ImageDraw.Draw(smask)
    sd.polygon(shield, fill=255)
    white = Image.new("RGBA", (S, S), (255, 255, 255, 255))
    img.paste(white, (0, 0), smask)
    # Brick wall inside the shield: blue mortar lines.
    wall = Image.new("L", (S, S), 0)
    wd = ImageDraw.Draw(wall)
    mortar = 30
    rows = [(330, 470), (470, 610), (610, 750)]
    for i, (y0, y1) in enumerate(rows):
        wd.rectangle([0, y0 - mortar // 2, S, y0 + mortar // 2], fill=255)
        off = 0 if i % 2 == 0 else 130
        for x in range(cx - 520 + off, cx + 520, 260):
            wd.rectangle([x - mortar // 2, y0, x + mortar // 2, y1], fill=255)
    wd.rectangle([0, 750 - mortar // 2, S, 750 + mortar // 2], fill=255)
    # Keep mortar only inside a shrunken shield.
    inner = Image.new("L", (S, S), 0)
    ImageDraw.Draw(inner).polygon(shield, fill=255)
    from PIL import ImageFilter
    inner = inner.filter(ImageFilter.MinFilter(61))
    from PIL import ImageChops
    wall = ImageChops.multiply(wall, inner)
    blue = Image.new("RGBA", (S, S), (24, 66, 132, 255))
    img.paste(blue, (0, 0), wall)
    return img

big = make()
sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
big.resize((256, 256), Image.LANCZOS).save(out + ".ico", sizes=[(s, s) for s in sizes])
big.resize((256, 256), Image.LANCZOS).save(out + "-256.png")
small = big.resize((64, 64), Image.LANCZOS)
open(out + "-64.rgba", "wb").write(small.tobytes())
# Preview sheet
sheet = Image.new("RGBA", (16+32+48+256+40, 260), (240, 240, 240, 255))
x = 5
for s in (16, 32, 48, 256):
    sheet.paste(big.resize((s, s), Image.LANCZOS), (x, 2), big.resize((s, s), Image.LANCZOS))
    x += s + 10
sheet.save(out + "-preview.png")
