#!/usr/bin/env python3
"""Release gate: every request adblock.turtlecute.org makes must be blocked.

Blindfold scores 100% on that public ad block test, and no list or release
ships below it. This is the static half of the gate: it runs anywhere (the
rules repo's Linux CI included) and checks the built Safari JSON lists against
the test's own requests in tools/fixtures/adblock-test.json:

  * each probe host, as the page requests it: a third-party fetch() to
    https://<host>/fakepage.html
  * the page's two ad scripts, as first-party <script src> loads

A request counts as blocked when, in some list, the last rule that applies
to it is a block (a later ignore-previous-rules in the same list cancels it,
as Safari does). Rules scoped to other sites, or to request types the test
does not use, do not count: a generic $ping,other rule does not stop a
fetch(), which is how 29 hosts slipped through before.

The live half is tools/sitecheck/adblock_benchmark.py, which runs the real
test in the iOS simulator's Safari.

    python3 tools/check_adblock_test.py ContentBlockers/*/blockerList.json
    python3 tools/check_adblock_test.py v1/ads.json v1/privacy.json v1/annoyances.json
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "adblock-test.json")


def domain_matches(patterns, host):
    """Safari if-domain / unless-domain semantics ("*" prefix = subdomains too)."""
    for p in patterns:
        p = p.lower()
        if p.startswith("*"):
            base = p[1:]
            if host == base or host.endswith("." + base):
                return True
        elif host == p:
            return True
    return False


def applies(trigger, url, page, resource_type, third_party):
    if "if-domain" in trigger and not domain_matches(trigger["if-domain"], page):
        return False
    if "unless-domain" in trigger and domain_matches(trigger["unless-domain"], page):
        return False
    if any(k in trigger for k in ("if-top-url", "unless-top-url", "if-frame-url", "unless-frame-url")):
        return False  # not used by Blindfold's converter for network rules; never count them
    types = trigger.get("resource-type")
    if types and resource_type not in types:
        return False
    load = trigger.get("load-type")
    if load and ("third-party" if third_party else "first-party") not in load:
        return False
    return _compiled(trigger).search(url) is not None


_CACHE = {}


def _compiled(trigger):
    key = (trigger["url-filter"], bool(trigger.get("url-filter-is-case-sensitive")))
    pattern = _CACHE.get(key)
    if pattern is None:
        pattern = re.compile(key[0], 0 if key[1] else re.IGNORECASE)
        _CACHE[key] = pattern
    return pattern


def blocked_by(rules, url, page, resource_type, third_party):
    state = False
    for rule in rules:
        kind = rule["action"]["type"]
        if kind not in ("block", "ignore-previous-rules"):
            continue
        if applies(rule["trigger"], url, page, resource_type, third_party):
            state = kind == "block"
    return state


def main(paths):
    if not paths:
        print(__doc__)
        return 2
    with open(FIXTURE) as f:
        fixture = json.load(f)
    page = fixture["page"]
    lists = []
    for path in paths:
        with open(path) as f:
            lists.append(json.load(f))

    requests = [(f"https://{h}/fakepage.html", "fetch", True) for h in fixture["hosts"]]
    requests += [(u, "script", False) for u in fixture["scripts"]]
    missed = [url for url, rtype, third in requests
              if not any(blocked_by(rules, url, page, rtype, third) for rules in lists)]

    total = len(requests) + 2  # the page also runs two cosmetic checks, covered by the Ads list
    print(f"adblock.turtlecute.org: {len(requests) - len(missed)}/{len(requests)} requests blocked "
          f"(page total {total}, cosmetic checks verified by the live benchmark)")
    for url in missed:
        print(f"  NOT BLOCKED: {url}")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
