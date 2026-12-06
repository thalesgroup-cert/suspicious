"""The plain-text version of one of our HTML mails.

Every mail Suspicious sends is rendered from an HTML template. A mail with no text part is read worse by
screen readers and text clients and is scored down by spam filters, which is an odd thing for a mail about phishing to
suffer. The text is made from the HTML that is sent, so the two never drift apart.
"""
from __future__ import annotations

import re

from bs4 import BeautifulSoup

# elements that start and end a line of text
_BLOCKS = ("p", "div", "li", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6", "section", "header",
           "footer", "blockquote", "hr")
_DROPPED = ("script", "style", "head", "title", "noscript")
_LINK_SCHEMES = ("http://", "https://", "mailto:")
_SPACES = re.compile(r"[ \t\r\f\v\xa0]+")
_BLANK_RUN = re.compile(r"\n{3,}")
# the preview-text padding of an HTML mail (U+034F and zero-width characters) means nothing in plain text
_FILLER = re.compile("[\u00ad\u034f\u200b-\u200f\u2060\ufeff]")


def html_to_text(html: str) -> str:
    """Readable plain text for ``html``: block elements become lines, a table row stays on one line, a link whose
    address is not already in its text is followed by the address, an image is replaced by its alt text."""
    soup = BeautifulSoup(html or "", "html.parser")
    for element in soup(_DROPPED):
        element.decompose()
    for image in soup.find_all("img"):
        image.replace_with(image.get("alt", "").strip())
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        label = anchor.get_text(" ", strip=True)
        if href.lower().startswith(_LINK_SCHEMES) and href.removeprefix("mailto:") not in label:
            anchor.append(f" ({href})")
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for cell in soup.find_all(["td", "th"]):
        cell.insert_after(" ")
    for row in soup.find_all("tr"):
        row.insert_after("\n")  # rows follow each other with no blank line between them
    for block in soup.find_all(_BLOCKS):
        block.insert_before("\n")
        block.insert_after("\n")
    lines = [_SPACES.sub(" ", _FILLER.sub("", line)).strip() for line in soup.get_text().split("\n")]
    return _BLANK_RUN.sub("\n\n", "\n".join(lines)).strip() + "\n"
