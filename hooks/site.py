"""MkDocs build hook for the blog's structure. Everything here is automatic:
drop a new writeup folder into an event and it shows up in the nav and the
counts on the next build.

- on_config: expands the `CTFs` nav entry into author sections (see AUTHORS),
  then one section per event, each listing its writeups (grouped by category
  folder where the event has them).
- on_page_content: adds the author label under the title of each writeup.
- placeholders filled in page markdown:
    <!-- CTF_EVENTS -->     events tables on ctfs/index.md, one per author
    <!-- EVENT_META -->     count + tracks line on each event's index.md
    <!-- EVENT_WRITEUPS --> list of the event's writeups on its index.md
    <!-- CTF_COUNT -->      total CTF writeups (home page)
    <!-- EVENT_COUNT -->    number of events/platforms (home page)
"""

import os

from mkdocs.utils import get_relative_url

# folder, display name, year (None = training platform), tracks, author
EVENTS = [
    ("ismctf2026", "ISM CTF", 2026, "Pwn, reversing, forensics", "me"),
    ("unbreakable2026", "Unbreakable", 2026, "Reversing, web, threat hunting, pwn", "ai"),
    ("rocsc2026", "ROCSC", 2026, "Web, pwn, OSINT, mobile, AI", "ai"),
    ("HackTheBox-University2025", "HTB University CTF", 2025, "Pwn, reversing, web, forensics", "ai"),
    ("rocsc2025", "ROCSC", 2025, "Web, OSINT", "ai"),
    ("ismctf2025", "ISM CTF", 2025, "Reversing", "me"),
    ("HackTheBox", "Hack The Box", None, "Crypto, reversing, web, pwn, blockchain", "ai"),
    ("cyberedu", "CyberEDU", None, "Pwn, crypto, forensics, web, stego", "me"),
    ("pwnable.kr", "pwnable.kr", None, "Binary exploitation, beginner to advanced", "ai"),
]

# who wrote the writeups of an event; also the order of the sections
AUTHORS = [("me", "Written by me"), ("ai", "Written with AI")]

CATEGORY_LABELS = {
    "blockchain": "Blockchain",
    "crypto": "Crypto",
    "cryptography": "Crypto",
    "forensics": "Forensics",
    "misc": "Misc",
    "pwn": "Pwn",
    "rev_engineering": "Reversing",
    "reverse_engineering": "Reversing",
    "reversing": "Reversing",
    "steganography": "Stego",
    "web": "Web",
}

# categories for events whose writeups are not sorted into category folders
CATEGORIES = {
    "rocsc2026": {
        "Crypto": ["fifteen-minutes"],
        "Web": ["Y", "open-tellmewhy"],
        "OSINT": ["museum", "wonderful-strangers", "art-gallery-heist"],
        "Pwn": ["directory", "ropy", "oshi"],
        "Mobile": ["avault", "in-search-of-a-lost-note"],
        "Network": ["chimera-void"],
        "AI": ["session-gpt"],
        "Misc": ["jail", "clanker-casino"],
        "Stego": ["echoes-of-the-past"],
    },
    "unbreakable2026": {
        "Forensics": ["tokio-magic", "ram-vault-beacon-malware"],
        "Web": ["demolition", "minegamble", "svfgp"],
        "Threat hunting": ["control", "unholy-land"],
        "Pwn": ["atypical-heap-reevenge"],
        "Reversing": ["jumpy", "substrate", "the-flag-is-a-lie"],
    },
    "rocsc2025": {
        "Web": ["formula1", "fruit-salad"],
        "OSINT": ["exfill-very funny"],
    },
    "ismctf2025": {"Reversing": ["crackmeifyoucan"]},
}

# folder name -> challenge name, where the two differ
NAMES = {
    "gta6": "FreeGTAVI",
    "keygen": "Keygen",
    "reaping": "Reaping",
    "vmlandcousin": "WelcomeToVMsLandCousin",
}

# event folder -> [(category or None, challenge name, src path)]
_EVENTS = {}


def _label(name, year):
    return "%s %s" % (name, year) if year else name


def _esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _scan(docs_dir, folder, exclude):
    base = os.path.join(docs_dir, folder)
    out = []
    for root, dirs, files in os.walk(base):
        dirs.sort(key=str.lower)
        for fn in sorted(files, key=str.lower):
            if not fn.endswith(".md"):
                continue
            rel = os.path.relpath(os.path.join(root, fn), docs_dir).replace(os.sep, "/")
            if rel == folder + "/index.md" or (exclude and exclude.match_file(rel)):
                continue
            mid = rel.split("/")[1:-1]
            if not mid:
                cat, name = None, os.path.splitext(fn)[0]
            elif len(mid) == 1:
                cat, name = None, mid[0]
            else:
                cat, name = mid[0], mid[-1]
            name = NAMES.get(name, name.replace("pwnable-", "", 1))
            out.append((cat, name, rel))
    out.sort(key=lambda e: (CATEGORY_LABELS.get(e[0], e[0] or ""), e[1].lower()))
    return out


def _events_by(author):
    return [e for e in EVENTS if e[4] == author and e[0] in _EVENTS]


# --------------------------------------------------------------------- nav --
def _event_nav(folder, entries):
    children = [folder + "/index.md"]
    if any(cat for cat, _, _ in entries):
        groups = {}
        for cat, name, rel in entries:
            groups.setdefault(CATEGORY_LABELS.get(cat, cat or "Other"), []).append({name: rel})
        children += [{label: items} for label, items in groups.items()]
    else:
        children += [{name: rel} for _, name, rel in entries]
    return children


def on_config(config):
    docs_dir = config["docs_dir"]
    _EVENTS.clear()
    for folder, *_ in EVENTS:
        if os.path.isfile(os.path.join(docs_dir, folder, "index.md")):
            _EVENTS[folder] = _scan(docs_dir, folder, config["exclude_docs"])

    nav = config.get("nav") or []
    for i, item in enumerate(nav):
        if isinstance(item, dict) and "CTFs" in item and isinstance(item["CTFs"], str):
            section = [item["CTFs"]]
            for author, title in AUTHORS:
                section.append({title: [
                    {_label(e[1], e[2]): _event_nav(e[0], _EVENTS[e[0]])}
                    for e in _events_by(author)
                ]})
            nav[i] = {"CTFs": section}
    return config


# ------------------------------------------------------------- placeholders --
def _url(files, src, page):
    f = files.get_file_from_path(src)
    return get_relative_url(f.url, page.file.url) if f else "#"


def _count_label(n):
    return "%d writeup%s" % (n, "" if n == 1 else "s")


def _events_table(files, page):
    out = []
    for author, title in AUTHORS:
        events = _events_by(author)
        if not events:
            continue
        rows = [
            '<li class="rows__headrow"><div class="rows__head"><span>year</span><span>name</span>'
            '<span class="row__tracks">tracks</span><span class="row__meta--end">writeups</span></div></li>'
        ]
        for folder, name, year, tracks, _ in events:
            rows.append(
                '<li><a href="%s"><span class="row__meta">%s</span><span class="row__name">%s</span>'
                '<span class="row__tracks">%s</span><span class="row__count">%d</span></a></li>'
                % (_url(files, folder + "/index.md", page), year or "", _esc(name),
                   _esc(tracks), len(_EVENTS[folder]))
            )
        out.append("## %s\n\n<ul class=\"rows rows--events\">\n%s\n</ul>\n" % (title, "\n".join(rows)))
    return "\n".join(out)


def _event_meta(folder):
    for d, _, _, tracks, author in EVENTS:
        if d == folder:
            return ('<p class="event-meta"><span><b>%d</b> %s</span><span>%s</span><span>%s</span></p>'
                    % (len(_EVENTS[folder]), "writeup" if len(_EVENTS[folder]) == 1 else "writeups",
                       _esc(tracks), dict(AUTHORS)[author]))
    return ""


def _event_writeups(folder, files, page):
    by_name = {n: cat for cat, names in CATEGORIES.get(folder, {}).items() for n in names}
    entries = sorted(
        ((CATEGORY_LABELS.get(cat, cat or by_name.get(name, "")), name, src)
         for cat, name, src in _EVENTS[folder]),
        key=lambda e: (e[0], e[1].lower()))
    flat = not any(cat for cat, _, _ in entries)
    rows, last = [], None
    for cat, name, src in entries:
        meta = "" if flat else '<span class="row__meta%s">%s</span>' % (
            " row__meta--same" if cat == last else "", _esc(cat))
        rows.append('<li><a href="%s">%s<span class="row__name">%s</span></a></li>'
                    % (_url(files, src, page), meta, _esc(name)))
        last = cat
    return '<ul class="rows rows--writeups%s">\n%s\n</ul>' % (" rows--flat" if flat else "", "\n".join(rows))


# ------------------------------------------------------------------- hook --
def on_page_markdown(markdown, page, config, files):
    if "<!--" not in markdown:
        return markdown

    if "<!-- CTF_EVENTS -->" in markdown:
        markdown = markdown.replace("<!-- CTF_EVENTS -->", _events_table(files, page))

    if "<!-- EVENT_META -->" in markdown:
        folder = page.file.src_uri.split("/")[0]
        markdown = markdown.replace("<!-- EVENT_META -->", _event_meta(folder) if folder in _EVENTS else "")

    if "<!-- EVENT_WRITEUPS -->" in markdown:
        folder = page.file.src_uri.split("/")[0]
        markdown = markdown.replace(
            "<!-- EVENT_WRITEUPS -->", _event_writeups(folder, files, page) if folder in _EVENTS else "")

    if "<!-- CTF_COUNT -->" in markdown:
        markdown = markdown.replace("<!-- CTF_COUNT -->", str(sum(len(v) for v in _EVENTS.values())))

    if "<!-- EVENT_COUNT -->" in markdown:
        markdown = markdown.replace("<!-- EVENT_COUNT -->", str(len(_EVENTS)))

    return markdown


def on_page_content(html, page, config, files):
    folder, _, rest = page.file.src_uri.partition("/")
    author = next((e[4] for e in EVENTS if e[0] == folder), None)
    if author is None or rest == "index.md":
        return html
    label = '<p class="byline">%s</p>' % dict(AUTHORS)[author]
    # pages without their own h1 get one from the theme, right above the content
    head, h1_end, tail = html.partition("</h1>")
    return head + h1_end + label + tail if h1_end else label + html
