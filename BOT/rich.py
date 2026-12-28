from __future__ import annotations

from typing import Any


class Rich:
    __slots__ = ("_parts",)

    def __init__(self, *parts: object) -> None:
        self._parts: list[str] = []
        for part in parts:
            self.add(part)

    def add(self, part: object) -> "Rich":
        if isinstance(part, Rich):
            self._parts.extend(part._parts)
        elif part is not None:
            self._parts.append(str(part))
        return self

    def build(self) -> str:
        return "".join(self._parts)

    def to_html(self) -> str:
        return self.build()

    def to_msg(self) -> dict[str, Any]:
        return {"html": self.to_html()}

    def to_tl(self) -> dict[str, Any]:
        return {"_": "inputRichMessageHTML", "html": self.to_html()}

    def __str__(self) -> str:
        return self.build()

    def __len__(self) -> int:
        return len(self.build())
