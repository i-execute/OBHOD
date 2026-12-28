from __future__ import annotations

import base64
import binascii
import struct
from html import escape
from html.parser import HTMLParser
from typing import Any

from telethon.extensions import html as tg_html
from telethon.tl import types


ENTITY_TYPES = {
    "messageEntityBold": types.MessageEntityBold,
    "messageEntityItalic": types.MessageEntityItalic,
    "messageEntityCode": types.MessageEntityCode,
    "messageEntityPre": types.MessageEntityPre,
    "messageEntityEmail": types.MessageEntityEmail,
    "messageEntityUrl": types.MessageEntityUrl,
    "messageEntityTextUrl": types.MessageEntityTextUrl,
    "messageEntityMentionName": types.MessageEntityMentionName,
    "messageEntityUnderline": types.MessageEntityUnderline,
    "messageEntityStrike": types.MessageEntityStrike,
    "messageEntityBlockquote": types.MessageEntityBlockquote,
    "messageEntityCustomEmoji": types.MessageEntityCustomEmoji,
    "messageEntitySpoiler": types.MessageEntitySpoiler,
}
BUTTON_TYPES = {
    "inlineButtonTypeCallback": types.InlineButtonTypeCallback,
    "inlineButtonTypeCopy": types.InlineButtonTypeCopy,
    "inlineButtonTypeSwitchInline": types.InlineButtonTypeSwitchInline,
    "inlineButtonTypeUrl": types.InlineButtonTypeUrl,
    "inlineButtonTypeWebView": types.InlineButtonTypeWebView,
    "inlineButtonTypeDisabled": types.InlineButtonTypeDisabled,
}
FORMATS = {"strong": "b", "em": "i", "del": "s", "mark": "b", "summary": "b", "caption": "b", "th": "b", **{f"h{i}": "b" for i in range(1, 7)}}
NATIVE_FORMATS = frozenset(("b", "i", "u", "s", "code", "pre", "a", "blockquote", "tg-emoji"))
BLOCKS = frozenset(("p", "div", "details", "summary", "ul", "ol", "table", "caption", "tr", "blockquote", "pre", "footer", "figure", "figcaption", "aside", *[f"h{i}" for i in range(1, 7)]))


def _legacy_dict(value: object) -> Any:
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    if isinstance(value, dict):
        result = {k: _legacy_dict(v) for k, v in value.items() if v is not None}
        kind = result.get("_")
        if isinstance(kind, str) and kind:
            result["_"] = kind[0].lower() + kind[1:]
        return result
    if isinstance(value, (list, tuple)):
        return [_legacy_dict(v) for v in value]
    return value


def _kwargs(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if k != "_"}


def _style(value: object) -> Any:
    if isinstance(value, types.KeyboardButtonStyle):
        return value
    if isinstance(value, dict):
        return types.KeyboardButtonStyle(**_kwargs(value))
    return None


def _button_from_spec(spec: dict[str, Any]) -> types.KeyboardInlineButton:
    label = str(spec.get("text", ""))
    if not label:
        raise ValueError("a Telegram button label is required")
    fields = [k for k in ("callback_data", "url", "switch_inline_query_current_chat", "switch_inline_query", "copy_text", "web_app", "disabled") if k in spec]
    if len(fields) != 1:
        raise ValueError("a Telegram button must have exactly one action")
    field = fields[0]
    value = spec[field]
    if field == "callback_data":
        data = value if isinstance(value, bytes) else str(value).encode("utf-8")
        if not 1 <= len(data) <= 64:
            raise ValueError("Telegram callback data must contain 1-64 bytes")
        action = types.InlineButtonTypeCallback(data=data)
    elif field == "copy_text":
        data = str(value.get("text", "")) if isinstance(value, dict) else str(value)
        if not 1 <= len(data) <= 256:
            raise ValueError("Telegram copy button text must contain 1-256 characters")
        action = types.InlineButtonTypeCopy(copy_text=data)
    elif field == "url":
        action = types.InlineButtonTypeUrl(url=str(value))
    elif field in ("switch_inline_query", "switch_inline_query_current_chat"):
        action = types.InlineButtonTypeSwitchInline(query=str(value), same_peer=field.endswith("current_chat"))
    elif field == "web_app":
        action = types.InlineButtonTypeWebView(url=str(value.get("url", "")) if isinstance(value, dict) else str(value))
    else:
        action = types.InlineButtonTypeDisabled()
    style = str(spec.get("style", "")).lower()
    icon = spec.get("icon_custom_emoji_id")
    style_args = {"bg_primary": style == "primary", "bg_danger": style == "danger", "bg_success": style == "success"}
    if icon:
        style_args["icon"] = int(icon)
    return types.KeyboardInlineButton(text=label, type=action, style=types.KeyboardButtonStyle(**style_args) if any(style_args.values()) else None)


def _validate_markup(markup: types.ReplyInlineMarkup) -> types.ReplyInlineMarkup:
    if sum(len(row.buttons) for row in markup.rows) > 100 or any(len(row.buttons) > 8 for row in markup.rows):
        raise ValueError("Telegram inline keyboard exceeds native limits")
    for row in markup.rows:
        for item in row.buttons:
            if not isinstance(item, types.KeyboardInlineButton) or not item.text:
                raise ValueError("invalid Telegram button")
            action = item.type
            if not isinstance(action, tuple(BUTTON_TYPES.values())):
                raise ValueError("unsupported Telegram button type")
            if isinstance(action, types.InlineButtonTypeCallback) and (not isinstance(action.data, bytes) or not 1 <= len(action.data) <= 64):
                raise ValueError("Telegram callback data must contain 1-64 bytes")
            if isinstance(action, types.InlineButtonTypeCopy) and (not isinstance(action.copy_text, str) or not 1 <= len(action.copy_text) <= 256):
                raise ValueError("Telegram copy button text must contain 1-256 characters")
    return markup


def native_markup(value: object) -> types.ReplyInlineMarkup | None:
    if value is None:
        return None
    if isinstance(value, types.ReplyInlineMarkup):
        return _validate_markup(value)
    if isinstance(value, list):
        value = {"inline_keyboard": value}
    if not isinstance(value, dict):
        raise ValueError("invalid Telegram reply markup")
    if "inline_keyboard" in value:
        return _validate_markup(types.ReplyInlineMarkup(rows=[types.KeyboardInlineButtonRow(buttons=[_button_from_spec(b) for b in row]) for row in value["inline_keyboard"] if row]))
    if value.get("_") not in ("replyInlineMarkup", "ReplyInlineMarkup"):
        raise ValueError("invalid Telegram reply markup")
    rows = []
    for row in value.get("rows", []):
        buttons = []
        for item in row.get("buttons", []):
            action = item.get("type")
            if not isinstance(action, dict):
                raise ValueError("invalid Telegram button type")
            kind = action.get("_", "")
            cls = BUTTON_TYPES.get(kind[:1].lower() + kind[1:])
            if cls is None:
                raise ValueError("unsupported Telegram button type")
            buttons.append(types.KeyboardInlineButton(text=str(item["text"]), type=cls(**_kwargs(action)), style=_style(item.get("style"))))
        if buttons:
            rows.append(types.KeyboardInlineButtonRow(buttons=buttons))
    return _validate_markup(types.ReplyInlineMarkup(rows=rows, force_reply=value.get("force_reply")))


def kbd_to_tl(rows: object) -> dict[str, Any] | None:
    markup = native_markup(rows)
    return _legacy_dict(markup) if markup is not None else None


def native_entities(entities: object) -> list[Any]:
    result = []
    for entity in entities or []:
        if not isinstance(entity, dict):
            result.append(entity)
            continue
        kind = entity.get("_", "")
        cls = ENTITY_TYPES.get(kind[:1].lower() + kind[1:])
        if cls is None:
            raise ValueError("unsupported Telegram entity")
        result.append(cls(**_kwargs(entity)))
    return result


def utf16_len(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


class FallbackParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.rows: list[list[dict[str, Any]]] = []
        self.row: list[dict[str, Any]] | None = None
        self.button: dict[str, Any] | None = None
        self.label: list[str] = []
        self.cells = 0
        self.emoji_depth = 0

    def boundary(self) -> None:
        if self.parts and not self.parts[-1].endswith("\n"):
            self.parts.append("\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        if tag == "tg-button":
            self.button = attr
            self.label = []
            return
        if self.button is not None:
            if tag == "tg-emoji":
                self.emoji_depth += 1
                icon = attr.get("emoji-id")
                if icon and icon.isdecimal():
                    self.button["icon_custom_emoji_id"] = icon
            return
        if tag in ("tg-button-row", "tr"):
            self.row = []
        if tag == "tr":
            self.cells = 0
        if tag in ("td", "th"):
            if self.cells:
                self.parts.append(" · ")
            self.cells += 1
        if tag in BLOCKS or tag in ("br", "hr", "li"):
            self.boundary()
        if tag == "li":
            self.parts.append("\u2022 ")
        mapped = FORMATS.get(tag, tag)
        if mapped in NATIVE_FORMATS:
            allowed = {"href"} if mapped == "a" else {"class"} if mapped == "code" else {"emoji-id"} if mapped == "tg-emoji" else set()
            args = "".join(f' {k}="{escape(str(v), quote=True)}"' for k, v in attrs if k in allowed and v is not None)
            self.parts.append(f"<{mapped}{args}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "tg-button" and self.button is not None:
            attr = self.button
            label = "".join(self.label).strip()
            field = str(attr.get("type", ""))
            mapping = {"callback_data": "data", "copy_text": "text", "url": "url", "switch_inline_query": "query", "switch_inline_query_current_chat": "query", "web_app": "url", "disabled": None}
            if label and field in mapping:
                key = mapping[field]
                spec = {"text": label, field: attr.get(key, "") if key is not None else True}
                for name in ("style", "icon_custom_emoji_id"):
                    if attr.get(name):
                        spec[name] = attr[name]
                if self.row is None:
                    self.rows.append([spec])
                else:
                    self.row.append(spec)
            self.button = None
            self.label = []
            self.emoji_depth = 0
            return
        if self.button is not None:
            if tag == "tg-emoji":
                self.emoji_depth = max(0, self.emoji_depth - 1)
            return
        mapped = FORMATS.get(tag, tag)
        if mapped in NATIVE_FORMATS:
            self.parts.append(f"</{mapped}>")
        if tag == "tr":
            while self.parts and self.parts[-1] == " · ":
                self.parts.pop()
        if tag in BLOCKS or tag == "li":
            self.boundary()
        if tag in ("tg-button-row", "tr") and self.row is not None:
            self.rows.extend(self.row[i:i + 8] for i in range(0, len(self.row), 8))
            self.row = None

    def handle_data(self, data: str) -> None:
        if self.button is not None:
            if not self.emoji_depth or not self.button.get("icon_custom_emoji_id"):
                self.label.append(data)
        else:
            self.parts.append(escape(data, quote=False))


def styled_html(source: str) -> tuple[str, list[Any], types.ReplyInlineMarkup | None]:
    parser = FallbackParser()
    parser.feed(source)
    parser.close()
    plain, entities = tg_html.parse("".join(parser.parts))
    if not plain.strip():
        plain = "·"
        entities = []
    limit = 4096
    if utf16_len(plain) > limit:
        used = 0
        count = 0
        for ch in plain:
            width = 2 if ord(ch) > 0xFFFF else 1
            if used + width >= limit:
                break
            used += width
            count += 1
        plain = plain[:count] + "\u2026"
        entities = [e for e in entities if e.offset + e.length <= used]
    markup = native_markup(parser.rows) if parser.rows else None
    return plain, entities, markup


def html_to_entities(source: str) -> tuple[str, list[dict[str, Any]]]:
    plain, entities, _ = styled_html(source)
    return plain, _legacy_dict(entities)


def rich_html(rich: object) -> str:
    if isinstance(rich, types.InputRichMessageHTML):
        return rich.html
    if isinstance(rich, dict):
        return str(rich.get("html", ""))
    to_html = getattr(rich, "to_html", None)
    return str(to_html()) if callable(to_html) else str(rich)


def fallback_payload(rich: object, reply_markup: object = None) -> tuple[str, list[Any], types.ReplyInlineMarkup | None]:
    text, entities, embedded = styled_html(rich_html(rich))
    external = native_markup(reply_markup)
    rows = (embedded.rows if embedded is not None else []) + (external.rows if external is not None else [])
    return text, entities, _validate_markup(types.ReplyInlineMarkup(rows=rows)) if rows else None


def inline_result(result: object, plain_rich: bool = False) -> types.InputBotInlineResult:
    if isinstance(result, types.InputBotInlineResult):
        if not plain_rich or not isinstance(result.send_message, types.InputBotInlineMessageRichMessage):
            return result
        text, entities, markup = fallback_payload(result.send_message.rich_message, result.send_message.reply_markup)
        return types.InputBotInlineResult(id=result.id, type=result.type, title=result.title, description=result.description, send_message=types.InputBotInlineMessageText(message=text, no_webpage=True, entities=entities, reply_markup=markup))
    if not isinstance(result, dict) or result.get("_") != "inputBotInlineResult":
        raise ValueError("invalid Telegram inline result")
    item = result["send_message"]
    if item.get("_") == "inputBotInlineMessageRichMessage":
        if plain_rich:
            text, entities, markup = fallback_payload(item["rich_message"], item.get("reply_markup"))
            message = types.InputBotInlineMessageText(message=text, no_webpage=True, entities=entities, reply_markup=markup)
        else:
            message = types.InputBotInlineMessageRichMessage(rich_message=types.InputRichMessageHTML(html=rich_html(item["rich_message"])), reply_markup=native_markup(item.get("reply_markup")))
    elif item.get("_") == "inputBotInlineMessageText":
        message = types.InputBotInlineMessageText(message=str(item["message"]), no_webpage=item.get("no_webpage", True), entities=native_entities(item.get("entities")), reply_markup=native_markup(item.get("reply_markup")))
    else:
        raise ValueError("invalid Telegram inline message")
    return types.InputBotInlineResult(id=str(result["id"]), type=str(result["type"]), title=result.get("title"), description=result.get("description"), send_message=message)


def inline_id(value: object) -> types.InputBotInlineMessageID | types.InputBotInlineMessageID64:
    if isinstance(value, (types.InputBotInlineMessageID, types.InputBotInlineMessageID64)):
        return value
    if isinstance(value, str):
        try:
            raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            if len(raw) == 20:
                dc_id, mid, access = struct.unpack("<iqq", raw)
                return types.InputBotInlineMessageID(dc_id, mid, access)
            if len(raw) == 24:
                dc_id, owner, mid, access = struct.unpack("<iqiq", raw)
                return types.InputBotInlineMessageID64(dc_id, owner, mid, access)
        except (ValueError, binascii.Error, struct.error):
            pass
        raise ValueError("invalid Telegram inline message identifier")
    if isinstance(value, dict):
        kind = value.get("_")
        if kind in ("inputBotInlineMessageID", "InputBotInlineMessageID"):
            return types.InputBotInlineMessageID(dc_id=int(value["dc_id"]), id=int(value["id"]), access_hash=int(value["access_hash"]))
        if kind in ("inputBotInlineMessageID64", "InputBotInlineMessageID64"):
            return types.InputBotInlineMessageID64(dc_id=int(value["dc_id"]), owner_id=int(value["owner_id"]), id=int(value["id"]), access_hash=int(value["access_hash"]))
    raise ValueError("invalid Telegram inline message identifier")
