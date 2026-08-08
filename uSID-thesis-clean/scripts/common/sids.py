"""Matching an address to the local SID that owns it.

This is the same class of hazard as the carrier arithmetic in `usid.py`, and it
belongs here for the same reason. Stage 2 uses this matching to decide which
node it must instrument for a given carrier; Stage 3 uses it to decide which
node was *supposed* to act on that carrier. If the two ever disagreed about
which SID covers an address - because one sorted its index by prefix length and
the other did not, say - Stage 3 would verify a hop sequence that Stage 2 never
observed, and the disagreement would surface as an unexplained INCOMPLETE
rather than as the bug it is.

There were three implementations before this module: `info_collector.match_localsid`
scanned for the longest match, while `journey_builder.match_sid` and
`plan_loader._match_sid` pre-sorted an index. All three agreed, which is luck
rather than design, and nothing kept them agreeing.
"""

import ipaddress


# A behaviour that forwards the carrier onward rather than consuming it. The
# catalogue is the authority on this; the set is the fallback used when a
# behaviour is not in the catalogue, which is why Stage 2 and Stage 3 must not
# each keep their own copy of it.
FORWARDING_BEHAVIOURS = frozenset({"uN", "uA", "End", "End.X", "End.T"})

# What a headend does when the plan does not name its behaviour.
DEFAULT_HEADEND_BEHAVIOUR = "H.Encaps"


def build_index(localsids, error=ValueError):
    """Declared local SIDs as a list of (network, node, entry), longest first.

    Args:
        localsids: the plan's `localsids` block - node name to a mapping that
            carries a `localsids` list.
        error: the exception type raised for a SID that is not an address.

    Sorting longest-prefix-first is what makes `match` a longest-prefix match:
    it returns the first covering entry, so the most specific must come first.
    """
    index = []
    if not localsids:
        return index

    for node in localsids:
        block = localsids[node]
        entries = block.get("localsids")
        if not entries:
            entries = []
        for entry in entries:
            sid = entry.get("sid")
            if not sid:
                continue
            try:
                network = ipaddress.IPv6Network(sid, strict=False)
            except ValueError as exc:
                raise error(
                    "Invalid local SID '" + str(sid) + "' declared on " + str(node)
                ) from exc
            index.append((network, node, entry))

    index.sort(key=_prefix_length, reverse=True)
    return index


def _prefix_length(item):
    # item is (network, node, entry); the sort key is the network's prefix length.
    return item[0].prefixlen


def match(index, addr):
    """The most specific declared local SID covering `addr`.

    Returns (node, entry), or None when nothing covers the address - including
    when `addr` is not an address at all. Both callers already treat None as
    "the path cannot be resolved past this point" and report it in their own
    vocabulary, so an unparseable address is a non-match rather than a crash.
    """
    try:
        address = ipaddress.IPv6Address(addr)
    except (ValueError, TypeError):
        return None
    for network, node, entry in index:
        if address in network:
            return node, entry
    return None


def behaviour_of(entry):
    """The behaviour an index entry declares, under either of its two keys."""
    behaviour = entry.get("behaviour")
    if not behaviour:
        behaviour = entry.get("action_keyword")
    return behaviour
