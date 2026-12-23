from __future__ import annotations

import re

import nh3

MAX_HTML_BYTES = 2 * 1024 * 1024
FRAME_SANDBOX = "allow-popups allow-popups-to-escape-sandbox"
FRAME_CSP = (
    "default-src 'none'; base-uri 'none'; img-src data:; style-src 'unsafe-inline'; "
    "form-action 'none'; frame-ancestors 'self'; sandbox " + FRAME_SANDBOX
)

_RASTER_IMAGE = re.compile(r"data:image/(?:png|jpeg|gif|webp);base64,", re.IGNORECASE)


def _mail_attribute(tag: str, name: str, value: str) -> str | None:
    if tag == "img" and name == "src" and not _RASTER_IMAGE.match(value):
        return None
    if (
        tag == "a"
        and name == "href"
        and not value.lower().startswith(("https://", "http://", "mailto:"))
    ):
        return None
    return value


_CLEANER = nh3.Cleaner(
    tags=nh3.ALLOWED_TAGS | {"center", "font", "del", "ins"},
    clean_content_tags={"script", "style", "svg", "math", "iframe", "object", "template"},
    attributes={
        **nh3.ALLOWED_ATTRIBUTES,
        "*": {"align", "dir", "lang", "style", "title"},
        "font": {"color", "face", "size"},
        "img": {"src", "alt", "width", "height"},
        "table": {"align", "bgcolor", "border", "cellpadding", "cellspacing", "width"},
        "td": {"align", "bgcolor", "colspan", "rowspan", "valign", "width"},
    },
    attribute_filter=_mail_attribute,
    url_relative="deny",
    url_schemes={"http", "https", "mailto", "data"},
    set_tag_attribute_values={"a": {"target": "_blank"}},
    filter_style_properties={
        "background-color",
        "border",
        "border-bottom",
        "border-collapse",
        "border-color",
        "border-radius",
        "border-style",
        "border-top",
        "border-width",
        "color",
        "font",
        "font-family",
        "font-size",
        "font-style",
        "font-weight",
        "height",
        "letter-spacing",
        "line-height",
        "margin",
        "margin-bottom",
        "margin-left",
        "margin-right",
        "margin-top",
        "max-width",
        "padding",
        "padding-bottom",
        "padding-left",
        "padding-right",
        "padding-top",
        "text-align",
        "text-decoration",
        "vertical-align",
        "white-space",
        "width",
    },
)


def render_message_html(html: str) -> str:
    body = _CLEANER.clean(html)
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Email HTML</title><style>"
        "body{margin:0;padding:clamp(12px,3vw,26px);background:#fff;color:#202124;"
        "font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}"
        "table,img{max-width:100%}img{height:auto}"
        "pre{white-space:pre-wrap}a{color:#24579c}"
        "</style></head><body>" + body + "</body></html>"
    )
