#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Fill in a form of an administration page, for the test suite.

Reads the page on standard input and writes the body of the POST request that
a browser would send, form-encoded, on standard output.

Usage:
    web-form.py --form ID --press BUTTON [--set FIELD=VALUE]... [--choose VALUE]...
                [--secret FIELD=FILE]...

FIELD is the end of a field name (the part after the last colon). --choose
picks VALUE in the only list that offers it, for the lists whose name is
generated. BUTTON is the end of the name of a button, or its label when only
one has it. A secret is read from a file, so that it is never on a command
line. An unknown field, option or button is an error.
"""
import argparse
import sys
from html.parser import HTMLParser
from urllib.parse import urlencode


class Form(HTMLParser):
    def __init__(self, form_id):
        super().__init__()
        self.form_id, self.inside = form_id, False
        self.fields, self.selects, self.buttons = {}, {}, []
        self.select = self.option = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = a.get("id") == self.form_id
        if not self.inside:
            return
        name = a.get("name")
        if tag == "input" and name:
            kind = a.get("type", "text")
            if kind == "submit":
                self.buttons.append((name, a.get("value", "")))
            elif kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields[name] = a.get("value", "on")
            elif kind != "button":
                self.fields[name] = a.get("value") or ""
        elif tag == "select" and name:
            self.select = name
            self.selects[name] = []
        elif tag == "option" and self.select:
            self.option = [a.get("value", ""), ""]
            self.selects[self.select].append(self.option)
            if "selected" in a or self.select not in self.fields:
                self.fields[self.select] = self.option[0]

    def handle_data(self, data):
        if self.option:
            self.option[1] += data

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False
        elif tag == "select":
            self.select = self.option = None
        elif tag == "option":
            self.option = None


def offers(options):
    return ", ".join("%s (%s)" % (o[1].strip(), o[0]) for o in options)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--form", required=True)
    parser.add_argument("--press", required=True)
    parser.add_argument("--set", action="append", default=[])
    parser.add_argument("--choose", action="append", default=[])
    parser.add_argument("--secret", action="append", default=[])
    args = parser.parse_args()
    form = Form(args.form)
    form.feed(sys.stdin.read())

    def field(suffix):
        known = set(form.fields) | set(form.selects)
        found = [n for n in known if n.rsplit(":", 1)[-1] == suffix]
        if len(found) != 1:
            sys.exit("no single field '%s'; fields: %s" % (suffix, ", ".join(sorted(known))))
        return found[0]

    for item in args.set:
        suffix, value = item.split("=", 1)
        name = field(suffix)
        if name in form.selects and value not in [o[0] for o in form.selects[name]]:
            sys.exit("'%s' does not offer '%s'; it offers: %s" % (suffix, value, offers(form.selects[name])))
        form.fields[name] = value
    for value in args.choose:
        found = [n for n, options in form.selects.items() if value in [o[0] for o in options]]
        if len(found) != 1:
            sys.exit("no single list offers '%s'; lists: %s" % (value, " | ".join(map(offers, form.selects.values()))))
        form.fields[found[0]] = value
    for item in args.secret:
        suffix, path = item.split("=", 1)
        with open(path, encoding="utf-8") as handle:
            form.fields[field(suffix)] = handle.read().strip()
    pressed = [b for b in form.buttons if args.press in (b[0].rsplit(":", 1)[-1], b[1])]
    if len(pressed) != 1:
        sys.exit("no single button '%s'; buttons: %s" % (args.press, form.buttons))
    form.fields[pressed[0][0]] = pressed[0][1]
    sys.stdout.write(urlencode(form.fields))


if __name__ == "__main__":
    main()
