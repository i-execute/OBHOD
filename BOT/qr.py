from __future__ import annotations

from io import BytesIO

import qrcode


def png_for(text: str) -> bytes:
    value = str(text or "")
    if not value:
        raise ValueError("QR content cannot be empty")

    image = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=8,
        border=4,
    )
    image.add_data(value)
    image.make(fit=True)
    rendered = image.make_image(fill_color="black", back_color="white")
    output = BytesIO()
    rendered.save(output, format="PNG")
    return output.getvalue()
