"""Safe Markdown rendering for AI output.

AI text is untrusted (it can echo uploaded/log content or be prompt-injected), so:
  * raw HTML is NOT allowed (it is escaped and shown as text),
  * links with dangerous schemes such as javascript: are not turned into links (markdown-it validates them),
  * images are disabled (a remote image URL could leak data to a third-party server),
  * links open in a new tab with rel="noopener noreferrer nofollow".
"""
from markdown_it import MarkdownIt
from markupsafe import Markup

_md = MarkdownIt("js-default", {"html": False, "linkify": False, "breaks": False}).enable("table").disable("image")


def render_markdown(text):
    html = _md.render(text or "")
    html = html.replace("<a href=", '<a target="_blank" rel="noopener noreferrer nofollow" href=')
    return Markup(html)