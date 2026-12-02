#!/usr/bin/env python3
"""Generate the cross-language checkpoint-receipt KAT over the canonical
39-node MMR (KAT-39), for draft-ietf-scitt-receipts-mmr-profile-01.

The Python reference is the arbiter: every number in the output comes from
algorithms.py / db.py. The tree is the working group's MMR(39): leaf n is the
-01 leaf_value at its node index, with empty ts-leaf-data and SHA-256 of n as
an 8-byte big-endian integer as its entry-digest. Sections:

  tree                 the 39 nodes, complete sizes, all 21 accumulators
  consistency_pairs    consistent_roots_for_sizes on every ordered pair of
                       complete sizes (210) plus the 21 from-empty pairs
  consistency_negatives  proof shapes every verifier MUST reject
  protected_headers    protected-header byte classes (protocol ADR-0072 D6 as
                       ADR-0075 amends it, and D7)
  keys, receipts, receipt_negatives  signed receipts under fixed test keys
  receipt_chains       receipts relaying several consistency proofs under
                       one signature (ADR-0066 D2)

Usage: gen_checkpoint_receipt_kat39.py [--known-answers PATH] > out.json
  --known-answers  path to the draft's tools/known-answers.json at the -01
                   tag; when given, the generated tree is asserted equal to
                   its MMR(39) nodes and heights.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import algorithms as alg  # noqa: E402
from db import FlatDB  # noqa: E402

# --------------------------------------------------------------------------
# minimal deterministic CBOR (RFC 8949 §4.2.1) for the pieces we emit
# --------------------------------------------------------------------------

def _head(mt, n):
    if n < 24:
        return bytes([(mt << 5) | n])
    for ai, fmt, lim in ((24, ">B", 1 << 8), (25, ">H", 1 << 16), (26, ">I", 1 << 32), (27, ">Q", 1 << 64)):
        if n < lim:
            return bytes([(mt << 5) | ai]) + struct.pack(fmt, n)
    raise ValueError(n)


def cbor_int(v):
    return _head(0, v) if v >= 0 else _head(1, -1 - v)


def cbor_bstr(b):
    return _head(2, len(b)) + b


def cbor_tstr(s):
    b = s.encode()
    return _head(3, len(b)) + b


def cbor_array(items):
    return _head(4, len(items)) + b"".join(items)


def cbor_map(pairs):
    """pairs: list of (encoded_key, encoded_value); sorted in the bytewise
    lexicographic order of the encoded keys (RFC 8949 section 4.2.1)."""
    enc = sorted(pairs, key=lambda kv: kv[0])
    return _head(5, len(enc)) + b"".join(k + v for k, v in enc)


def cbor_tag(n, item):
    return _head(6, n) + item


CBOR_NULL = b"\xf6"

LABEL_ALG, LABEL_VDS, LABEL_VDP = 1, 395, 396
VDS_MMR_CONSISTENCY = 3
KEY_CONSISTENCY_PROOF = -2
LABEL_TREE_SIZE_2 = -65535 - 398  # -65933
ALG_ES256, ALG_KS256 = -7, -65799


def protected_header(alg_id, size2, extra=()):
    pairs = [(cbor_int(LABEL_ALG), cbor_int(alg_id)),
             (cbor_int(LABEL_VDS), cbor_int(VDS_MMR_CONSISTENCY)),
             (cbor_int(LABEL_TREE_SIZE_2), cbor_int(size2))]
    pairs += list(extra)
    return cbor_map(pairs)


def sig_structure(protected, payload):
    return cbor_array([cbor_tstr("Signature1"), cbor_bstr(protected), cbor_bstr(b""), cbor_bstr(payload)])


def consistency_proof_bstr(size1, size2, paths, right):
    return cbor_bstr(cbor_array([cbor_int(size1), cbor_int(size2),
                                 cbor_array([cbor_array([cbor_bstr(n) for n in p]) for p in paths]),
                                 cbor_array([cbor_bstr(n) for n in right])]))


def receipt_cbor(protected, proof_bstr, signature):
    """The one-proof receipt: the consistency-proof key carries an array of
    one encoded proof, the form every sealed checkpoint carries (the draft's
    `consistency-proofs = [ + consistency-proof ]`).

    This is the form the `receipts` and `receipt_negatives` rows pin.
    """
    return receipt_chain_cbor(protected, [proof_bstr], signature)


def receipt_bare_cbor(protected, proof_bstr, signature):
    """The bare form: the consistency-proof key carries the encoded proof
    itself, not an array of it (protocol ADR-0066 D9 still allows it)."""
    unprotected = cbor_map([(cbor_int(LABEL_VDP), cbor_map([(cbor_int(KEY_CONSISTENCY_PROOF), proof_bstr)]))])
    return cbor_tag(18, cbor_array([cbor_bstr(protected), unprotected, CBOR_NULL, cbor_bstr(signature)]))


def receipt_chain_cbor(protected, proof_bstrs, signature):
    """The draft's `consistency-proofs = [ + consistency-proof ]`: the
    consistency-proof key carries an array of one or more encoded proofs, in
    fold order."""
    proofs = cbor_array(list(proof_bstrs))
    unprotected = cbor_map([(cbor_int(LABEL_VDP), cbor_map([(cbor_int(KEY_CONSISTENCY_PROOF), proofs)]))])
    return cbor_tag(18, cbor_array([cbor_bstr(protected), unprotected, CBOR_NULL, cbor_bstr(signature)]))


# --------------------------------------------------------------------------
# tree
# --------------------------------------------------------------------------

def hx(b):
    return b.hex()


def leaf_value(i, ts_leaf_data, entry_digest):
    """The -01 leaf (draft section 4.3): H(0x00 || pos || H(ts-leaf-data) || entry-digest)."""
    h = hashlib.sha256()
    h.update(b"\x00")
    h.update((i + 1).to_bytes(8, byteorder="big", signed=False))
    h.update(hashlib.sha256(ts_leaf_data).digest())
    h.update(entry_digest)
    return h.digest()


def build_tree():
    db = FlatDB()
    leaves = [alg.mmr_index(n) for n in range(alg.leaf_count(38))]
    for n, i in enumerate(leaves):
        assert len(db.store) == i
        alg.add_leaf_hash(db, leaf_value(i, b"", hashlib.sha256(n.to_bytes(8, "big")).digest()))
    nodes = [db.get(i) for i in range(39)]
    complete_sizes = [s for s in range(1, 40) if alg.mmr_size_for_leaf_count(alg.leaf_count(s - 1)) == s]
    acc = {}
    for s in complete_sizes:
        pk = alg.peaks(s - 1)
        acc[str(s)] = {"peak_indices": pk, "peaks_hex": [hx(db.get(i)) for i in pk]}
    tree = {
        "leaf_rule": "leaf_value(i, ts-leaf-data, entry-digest) of draft -01 section 4.3: sha256(0x00 || BE8(i + 1) || sha256(ts-leaf-data) || entry-digest), here with empty ts-leaf-data and entry-digest sha256(BE8(n)) for leaf n (n the leaf ordinal, i its node index)",
        "interior_rule": "sha256(BE8(pos) || left || right) with pos = mmr_index + 1 (hash_pospair64)",
        "node_count": 39,
        "leaf_count": len(leaves),
        "leaf_mmr_indices": leaves,
        "complete_mmr_sizes": complete_sizes,
        "complete_mmr_indices": [s - 1 for s in complete_sizes],
        "nodes_hex": [hx(n) for n in nodes],
        "accumulators": acc,
    }
    return db, tree, complete_sizes


def check_against_known_answers(tree, path):
    """The draft's own known answers are the oracle: tools/known-answers.json at
    the -01 tag, computed by running the draft's python blocks."""
    ka = json.loads(Path(path).read_text())
    assert ka["mmr39"]["nodes"] == tree["nodes_hex"], "MMR(39) nodes differ from the draft's known answers"
    assert [alg.index_height(i) for i in range(39)] == ka["mmr39"]["heights"]
    assert ka["mmr39"]["leaves"] == tree["leaf_count"]
    for row in ka["inclusion"]:
        assert alg.inclusion_proof_path(row["index"], row["size"] - 1) == row["path_indices"]
    for row in ka["consistency"]:
        assert row["accumulatorto"] == tree["accumulators"][str(row["sizeto"])]["peaks_hex"]
    print("the tree agrees with the draft's known answers", file=sys.stderr)


# --------------------------------------------------------------------------
# consistency pairs and negatives
# --------------------------------------------------------------------------

def proof_for(db, s1, s2):
    if s1 == 0:
        return [], []
    acc = [db.get(i) for i in alg.peaks(s1 - 1)]
    paths = [[db.get(k) for k in p] for p in alg.consistency_proof_paths(s1 - 1, s2 - 1)]
    return acc, paths


def pair_row(db, s1, s2):
    acc, paths = proof_for(db, s1, s2)
    roots, nright = alg.consistent_roots_for_sizes(s1, s2, acc, paths)
    target = [db.get(i) for i in alg.peaks(s2 - 1)]
    right = target[len(roots):]
    assert len(right) == nright and roots + right == target
    return {
        "name": f"{s1}-to-{s2}",
        "tree_size_1": s1, "tree_size_2": s2,
        "accumulator_from_hex": [hx(a) for a in acc],
        "paths_hex": [[hx(n) for n in p] for p in paths],
        "roots_hex": [hx(r) for r in roots],
        "right_peak_count": nright,
        "right_peaks_hex": [hx(r) for r in right],
        "accumulator_to_hex": [hx(t) for t in target],
    }


def negatives(db):
    rows = []

    def add(name, base, mutation, s1, s2, acc, paths, right, cls):
        try:
            alg.consistent_roots_for_sizes(s1, s2, acc, paths)
            ok = True
        except ValueError:
            ok = False
        # base_mismatch and right_peak_count are outside the fold's own checks
        if cls not in ("base_mismatch", "right_peak_count_mismatch"):
            assert not ok, name
        rows.append({
            "name": name, "base": base, "mutation": mutation,
            "tree_size_1": s1, "tree_size_2": s2,
            "accumulator_from_hex": [hx(a) for a in acc],
            "paths_hex": [[hx(n) for n in p] for p in paths],
            "right_peaks_hex": [hx(r) for r in right],
            "expect": {"result": "reject", "class": cls},
        })

    acc, paths = proof_for(db, 7, 15)
    target = [db.get(i) for i in alg.peaks(14)]
    add("size-must-increase/7-to-7", "7-to-15", "tree_size_2 set equal to tree_size_1", 7, 7, acc, paths, [], "size_must_increase")
    add("incomplete-tree-size/7-to-9", "7-to-15", "tree_size_2 set to 9, which is not a complete MMR size", 7, 9, acc, paths, [], "incomplete_tree_size")
    add("peak-count-mismatch/7-to-15-missing-peak", "7-to-15", "last accumulator entry and its path removed", 7, 15, acc[:-1], paths[:-1], [], "peak_count_mismatch")
    add("path-length-mismatch/1-to-3-empty-path", "1-to-3", "the single path emptied; sizes imply length 1", 1, 3, *proof_for(db, 1, 3)[:1], [[]], [], "path_length_mismatch")
    a2, p2 = proof_for(db, 7, 15)
    p2 = [p + [db.get(0)] for p in p2]
    add("path-length-mismatch/7-to-15-lengthened", "7-to-15", "one node appended to every path", 7, 15, a2, p2, [], "path_length_mismatch")
    a3, p3 = proof_for(db, 10, 15)
    p3[1] = [b"\x00" * 32] + p3[1][1:]
    add("root-mismatch/10-to-15-altered-sibling", "10-to-15", "first sibling of the second path zeroed; two paths under one target peak prove different roots", 10, 15, a3, p3, [], "root_mismatch")
    a4, p4 = proof_for(db, 7, 8)
    add("right-peak-count-mismatch/7-to-8-surplus", "7-to-8", "an extra right peak supplied; the sizes fix the count at 1", 7, 8, a4, p4, [db.get(7), db.get(0)], "right_peak_count_mismatch")
    a5, p5 = proof_for(db, 7, 8)
    add("base-mismatch/declared-4-trusted-7", "7-to-8", "proof declares tree_size_1 = 4 while the verifier's trusted size is 7; the verifier compares and rejects before folding", 4, 8, a5, p5, [db.get(7)], "base_mismatch")
    rows[-1]["trusted_tree_size_1"] = 7
    return rows


# --------------------------------------------------------------------------
# protected-header classes (protocol ADR-0072 D6 as ADR-0075 amends it, D7):
# the map head and its labels in shortest form, the labels in bytewise order,
# each an integer within int64 or a definite-length text string; the value of
# an unread label stepped over whatever its type, checked only as well formed
# and nested at most 16 deep; a value the verifier reads read by value,
# whatever its encoding; crit read; vds compared with the trusted value 3
# --------------------------------------------------------------------------

def header_rows():
    H = "a3012619018b033a0001018c08"
    VDS, SIZE8 = "19018b03", "3a0001018c08"
    rows = []

    def acc(name, hexs, note, size=8):
        rows.append({"name": name, "hex": hexs, "note": note, "expect": {"result": "accept", "tree_size_2": size}})

    def rej(name, hexs, note, reason):
        rows.append({"name": name, "hex": hexs, "note": note, "expect": {"result": "reject", "reason": reason}})

    def absent(name, hexs, note):
        rows.append({"name": name, "hex": hexs, "note": note, "expect": {"result": "absent"}})

    def under7(value_hex):
        """{1: -7, 7: value, 395: 3, -65933: 8}: label 7 sorts between 1 and 395."""
        return "a4012607" + value_hex + VDS + SIZE8

    def nest(depth, kinds, inner="00"):
        """`depth` containers around `inner`, cycling through `kinds`: the
        outermost is the label's value (depth 0), so `inner` sits at `depth`.
        An indefinite-length array opens with 9f and closes with a break, and
        an indefinite-length map ({_ 0: ...}) opens with bf 00."""
        out = inner
        for d in reversed(range(depth)):
            k = kinds[d % len(kinds)]
            if k == "indefinite-array":
                out = "9f" + out + "ff"
            elif k == "indefinite-map":
                out = "bf00" + out + "ff"
            else:
                out = {"array": "81", "map": "a100", "tag": "c1"}[k] + out
        return out

    acc("canonical/size-8", H, "the sealer's ES256 header, size 8 as a 1-byte uint")
    acc("canonical/size-1", "a3012619018b033a0001018c01", "the sealer's ES256 header, size 1", 1)
    acc("canonical/ks256-size-8", "a3013a0001010619018b033a0001018c08", "the sealer's KS256 header (alg -65799)")
    acc("canonical/size-39-1-byte-arg", "a3012619018b033a0001018c1827", "size 39 needs a 1-byte argument (0x18 0x27)", 39)
    acc("canonical/size-2^40-8-byte-arg", "a3012619018b033a0001018c1b0000010000000000", "size 2^40 needs an 8-byte argument; accepted by the header parser (the fold rejects it later as incomplete). Kept below 2^53 so every JSON consumer reads it exactly", 1 << 40)
    # skip: an unread label carrying any type of value
    acc("skip/int", under7("182a"), "{7: 42} under an unread label")
    acc("skip/negative-int", under7("20"), "{7: -1}")
    acc("skip/bstr", under7("420102"), "{7: h'0102'}")
    acc("skip/tstr", under7("626869"), "{7: \"hi\"}")
    acc("skip/mt7-false", under7("f4"), "{7: false}")
    acc("skip/mt7-true", under7("f5"), "{7: true}")
    acc("skip/mt7-null", under7("f6"), "{7: null}")
    acc("skip/mt7-undefined", under7("f7"), "{7: undefined}; any well-formed simple value is skipped")
    acc("skip/mt7-simple-16", under7("f0"), "{7: simple(16)}; a one-byte unassigned simple value (0 to 19) is well formed")
    acc("skip/mt7-simple-40", under7("f828"), "{7: simple(40)}")
    acc("skip/mt7-half-float-1.0", under7("f93c00"), "{7: 1.0} as a half float, its shortest form")
    acc("skip/mt7-half-nan", under7("f97e00"), "{7: NaN} as f9 7e00, the NaN core deterministic encoding writes")
    acc("skip/mt7-half-inf", under7("f97c00"), "{7: Infinity} as a half float")
    acc("skip/mt7-double-float-1e300", under7("fb7e37e43c8800759c"), "{7: 1e300}; no shorter form preserves the value")
    acc("skip/mt7-single-100000", under7("fa47c35000"), "{7: 100000.0} as a single, its shortest form: 100000 is beyond a half's largest finite value, 65504")
    acc("skip/mt7-single-65536", under7("fa47800000"), "{7: 65536.0} as a single: its mantissa fits a half, its exponent does not")
    acc("skip/mt7-single-1.1", under7("fa3f8ccccd"), "{7: 1.1} as a single; a half does not hold it and the exponent is in a half's range")
    acc("skip/mt7-double-0.1", under7("fb3fb999999999999a"), "{7: 0.1} as a double; a single does not hold it and the exponent is in a single's range")
    acc("skip/mt7-single-subnormal-not-half", under7("fa33c00000"), "{7: 1.5 * 2^-24} as a single; below a half's subnormal precision, so no half holds it")
    acc("skip/uint-beyond-int64-under-unread-label", under7("1b8000000000000000"), "{7: 2^63}; an unread label's value is stepped over whatever it holds (ADR-0075 D1), and the int64 rule applies to labels only (D2)")
    acc("skip/nint-beyond-int64-under-unread-label", under7("3bffffffffffffffff"), "{7: -2^64}")
    acc("skip/nested-map-key-beyond-int64", under7("a11b800000000000000000"), "{7: {2^63: 0}}; a map key below an unread label is any item")
    acc("skip/array-under-unread-label", under7("80"), "{7: []}")
    acc("skip/map-under-unread-label", under7("a0"), "{7: {}}")
    acc("skip/tag-under-unread-label", under7("c108"), "{7: 1(8)}; tags are not interpreted, their content is stepped over as an item")
    acc("skip/bignum-with-leading-zero", under7("c2420001"), "{7: 2(h'0001')}; the content of a bignum tag is stepped over as a byte string, not read as a number")
    acc("skip/nested-containers", under7("8301a161614101c120"), "{7: [1, {\"a\": h'01'}, 1(-1)]}; every item stepped over, none read")
    acc("skip/nested-map-bstr-key", under7("a1410100"), "{7: {h'01': 0}}; below an unread label a map key is any item, the label-type rule of ADR-0075 D2 does not apply")
    acc("skip/nested-map-array-key", under7("a18000"), "{7: {[]: 0}}; an array as a map key below an unread label")
    acc("skip/text-string-label", H[:1] + "4" + H[2:] + "616100", "{1: -7, 395: 3, -65933: 8, \"a\": 0}; a text-string label (RFC 9052 section 3) sorts after every integer label bytewise")
    acc("skip/two-text-labels-in-order", "a5012619018b033a0001018c08616100616200", "{1: -7, 395: 3, -65933: 8, \"a\": 0, \"b\": 0}; text labels in bytewise order")
    acc("skip/two-unread-labels-bytewise-order", "a501261818" + "00" + VDS + "2000" + SIZE8,
        "keys 1, 24 (0x1818), 395, -1 (0x20), -65933 in bytewise order: 0x18 < 0x19 < 0x20 < 0x3a, whatever the length of each key")
    acc("skip/depth-16-arrays", under7(nest(16, ["array"])), "{7: [[...[0]...]]}: sixteen arrays, so the integer sits at depth 16, the deepest allowed (the value is depth 0)")
    acc("skip/depth-16-empty-array", under7(nest(16, ["array"], "80")), "sixteen arrays around an empty array: the empty array is an item at depth 16 and holds nothing deeper")
    acc("skip/depth-16-mixed", under7(nest(16, ["array", "map", "tag"])), "arrays, maps ({0: ...}) and tags (1(...)) in turn, sixteen deep, the integer at depth 16")
    # skip: what is not checked in an unread label's value (ADR-0075 D1, D5):
    # float form, head length, definite lengths, nested map keys and UTF-8
    acc("skip/mt7-single-float-1.0", under7("fa3f800000"), "{7: 1.0} as a single, though a half holds it: a float's form is not checked")
    acc("skip/mt7-double-float-1.0", under7("fb3ff0000000000000"), "{7: 1.0} as a double")
    acc("skip/mt7-double-100000", under7("fb40f86a0000000000"), "{7: 100000.0} as a double, though a single holds it")
    acc("skip/mt7-double-nan", under7("fb7ff8000000000000"), "{7: NaN} as a double: a NaN's form is not checked")
    acc("skip/mt7-half-nan-payload", under7("f97e01"), "{7: NaN} with a payload, as a half float")
    acc("skip/mt7-half-nan-negative", under7("f9fe00"), "{7: negative NaN} as a half float")
    acc("skip/nested-half-signalling-nan", under7("81f97c01"), "{7: [signalling NaN as a half float]}")
    acc("skip/mt7-single-subnormal-half", under7("fa33800000"), "{7: 2^-24} as a single, though a half holds it as a subnormal")
    acc("skip/mt7-single-inf", under7("fa7f800000"), "{7: Infinity} as a single")
    acc("skip/mt7-double-inf", under7("fb7ff0000000000000"), "{7: Infinity} as a double")
    acc("skip/nested-single-float-1.0", under7("81fa3f800000"), "{7: [1.0 as a single]}")
    acc("skip/nested-non-shortest-int", under7("811800"), "{7: [0 as a 1-byte argument]}: the length of a head is not checked")
    acc("skip/array-count-not-shortest", under7("980100"), "{7: [0]} with the array count as a 1-byte argument")
    acc("skip/map-count-not-shortest", under7("b8010000"), "{7: {0: 0}} with the map count as a 1-byte argument")
    acc("skip/bstr-length-not-shortest", under7("580101"), "{7: h'01'} with the byte-string length as a 1-byte argument")
    acc("skip/tstr-length-not-shortest", under7("780161"), "{7: \"a\"} with the text-string length as a 1-byte argument")
    acc("skip/negative-int-not-shortest", under7("3800"), "{7: -1} with the negative integer's argument as 1 byte")
    acc("skip/tag-head-not-shortest", under7("d80108"), "{7: 1(8)} with the tag number as a 1-byte argument")
    acc("skip/indefinite-bstr", under7("5f4101ff"), "{7: (_ h'01')}: an indefinite-length byte string of one chunk")
    acc("skip/indefinite-tstr", under7("7f6161ff"), "{7: (_ \"a\")}: an indefinite-length text string of one chunk")
    acc("skip/nested-indefinite-array", under7("819fff"), "{7: [[_ ]]}: an indefinite-length array below the label")
    acc("skip/nested-map-key-order", under7("a202000100"), "{7: {2: 0, 1: 0}}: the key order of a nested map is not checked")
    acc("skip/nested-duplicate-key", under7("a201000100"), "{7: {1: 0, 1: 0}}: a key repeated in a nested map is not looked for (ADR-0075 D5)")
    acc("skip/nested-invalid-utf8", under7("8161ff"), "{7: [tstr(0xff)]}: text is not checked as UTF-8")
    acc("skip/invalid-utf8-under-unread-label", under7("61ff"), "{7: tstr(0xff)}")
    acc("skip/cwt-claims-keys-out-of-order", "a401260f" + "a2" + hx(cbor_int(2) + cbor_tstr("sub") + cbor_int(1) + cbor_tstr("iss")) + VDS + SIZE8,
        "{1: -7, 15: {2: \"sub\", 1: \"iss\"}, 395: 3, -65933: 8}: CWT Claims (label 15) with its keys out of order, stepped over")
    # skip: indefinite lengths under an unread label (ADR-0075 D1)
    acc("skip/indefinite-map", under7("bf0000ff"), "{7: {_ 0: 0}}: an indefinite-length map under an unread label; the header's own map head stays definite (reject/indefinite-map)")
    acc("skip/indefinite-bstr-no-chunks", under7("5fff"), "{7: (_ )}: an indefinite-length byte string of no chunks")
    acc("skip/depth-16-indefinite-arrays", under7(nest(16, ["indefinite-array"])), "sixteen indefinite-length arrays: each counts as its definite form does, so the integer sits at depth 16")
    acc("skip/depth-16-indefinite-maps", under7(nest(16, ["indefinite-map"])), "sixteen indefinite-length maps ({_ 0: ...}): each counts as its definite form does, its keys and values one deeper than the map, so the integer sits at depth 16")
    acc("skip/depth-16-indefinite-bstr", under7(nest(16, ["array"], "5f4101ff")), "sixteen arrays around an indefinite-length byte string of one chunk: the string sits at depth 16, and its chunk is part of it, adding no depth")
    acc("skip/depth-16-empty-indefinite-array", under7(nest(16, ["array"], "9fff")), "sixteen arrays around an empty indefinite-length array: it counts as an empty definite array does, an item at depth 16 that holds nothing deeper, though its break comes only after its head")
    acc("skip/depth-16-empty-indefinite-map", under7(nest(16, ["array"], "bfff")), "sixteen arrays around an empty indefinite-length map: an item at depth 16 that holds nothing deeper")
    # read: a value the verifier reads is read by value, whatever its encoding (ADR-0075 D3)
    acc("read/non-shortest-value-4-byte", "a3012619018b033a0001018c1a00000008", "size 8 as a 4-byte argument: tree-size-2 is read by value")
    acc("read/non-shortest-value-1-byte", "a3012619018b033a0001018c1808", "size 8 as a 1-byte argument")
    acc("read/vds-1-byte-arg", "a3012619018b18033a0001018c08", "{1: -7, 395: 3 as a 1-byte argument, -65933: 8}: vds is read by value")
    acc("read/alg-1-byte-arg", "a3013806" + VDS + SIZE8, "{1: -7 as a 1-byte argument, 395: 3, -65933: 8}: alg is read by value")
    acc("crit/lists-vds", "a4012602" + "8119018b" + VDS + SIZE8, "{1: -7, 2: [395], 395: 3, -65933: 8}: crit lists a label the verifier implements")
    acc("crit/indefinite-array-lists-vds", "a4012602" + "9f19018bff" + VDS + SIZE8, "{1: -7, 2: [_ 395], 395: 3, -65933: 8}: crit as an indefinite-length array, its labels read by value (ADR-0075 D3)")
    acc("crit/non-shortest-label", "a4012602" + "811a0000018b" + VDS + SIZE8, "{1: -7, 2: [395 as a 4-byte argument], 395: 3, -65933: 8}: a label in crit is read by value, so it matches 395 though its bytes differ from the label's (ADR-0075 D3)")
    acc("crit/non-shortest-array-head", "a4012602" + "980119018b" + VDS + SIZE8, "{1: -7, 2: [395] with its count as a 1-byte argument (98 01), 395: 3, -65933: 8}: crit is read by value, its array head as well as its labels (ADR-0075 D3)")
    absent("absent/no-tree-size-label", "a2012619018b03", "{1: -7, 395: 3}: the pre-ADR-0066 header; no signed size")
    # reject: the nesting limit
    rej("reject/depth-17-arrays", under7(nest(17, ["array"])), "seventeen arrays: the integer sits at depth 17", "nesting_too_deep")
    rej("reject/depth-17-mixed", under7(nest(17, ["array", "map", "tag"])), "arrays, maps and tags in turn, seventeen deep", "nesting_too_deep")
    rej("reject/depth-17-indefinite-arrays", under7(nest(17, ["indefinite-array"])), "seventeen indefinite-length arrays: the integer sits at depth 17", "nesting_too_deep")
    rej("reject/depth-17-indefinite-maps", under7(nest(17, ["indefinite-map"])), "seventeen indefinite-length maps: the integer sits at depth 17", "nesting_too_deep")
    rej("reject/crit-depth-17-arrays", "a4012602" + nest(17, ["array"]) + VDS + SIZE8, "{1: -7, 2: [[...[0]...]], 395: 3, -65933: 8}: crit's value is seventeen arrays deep. Every label's value is stepped over, its form and depth checked, before a read label's value is read under its type rules, so nesting_too_deep, not crit_invalid (ADR-0075 D3)", "nesting_too_deep")
    # reject: crit
    rej("reject/crit-lists-unread-label", "a5012602810707" + "00" + VDS + SIZE8, "{1: -7, 2: [7], 7: 0, ...}: crit lists a label the verifier does not implement", "crit_unsupported")
    rej("reject/crit-empty", "a401260280" + VDS + SIZE8, "{1: -7, 2: [], ...}: crit must be a non-empty array", "crit_invalid")
    rej("reject/crit-empty-indefinite", "a4012602" + "9fff" + VDS + SIZE8, "{1: -7, 2: [_ ], ...}: an empty indefinite-length crit is empty too, though its head carries no count (ADR-0072 D6.4, ADR-0075 D3)", "crit_invalid")
    rej("reject/crit-lists-absent-label", "a302810119018b033a0001018c08", "{2: [1], 395: 3, -65933: 8}: crit lists label 1, which is implemented but absent", "crit_invalid")
    rej("reject/crit-lists-absent-unimplemented-label", "a4012602" + "8107" + VDS + SIZE8, "{1: -7, 2: [7], 395: 3, -65933: 8}: crit lists label 7, which is absent and not implemented; presence is checked before support, so crit is invalid, not unsupported", "crit_invalid")
    rej("reject/crit-lists-text-and-absent-label", "a4012602" + "82616107" + VDS + SIZE8, "{1: -7, 2: [\"a\", 7], 395: 3, -65933: 8}: the text string \"a\" would be unsupported, but label 7 is absent, and presence is checked over the whole of crit before support (ADR-0075 D3)", "crit_invalid")
    rej("reject/crit-lists-unimplemented-then-absent-label", "a5012602" + "820704" + "0700" + VDS + SIZE8, "{1: -7, 2: [7, 4], 7: 0, 395: 3, -65933: 8}: label 7 is present but not implemented, and label 4 after it is absent; presence is checked over the whole of crit before support, not label by label, so crit is invalid", "crit_invalid")
    rej("reject/crit-lists-float-label", "a401260281f95e2c19018b033a0001018c08", "{1: -7, 2: [395.0 as a half float], 395: 3, -65933: 8}: a crit label is an integer or a text string", "crit_invalid")
    rej("reject/crit-lists-byte-string", "a4012602" + "814161" + VDS + SIZE8, "{1: -7, 2: [h'61'], 395: 3, -65933: 8}: a byte string is not a label, so crit is invalid; only a text string in crit is unsupported without being compared (ADR-0072 D6.4, ADR-0075 D3), and a verifier that treats a string of either major type as one gives crit_unsupported", "crit_invalid")
    rej("reject/crit-not-an-array", "a401260219018b" + VDS + SIZE8, "{1: -7, 2: 395, ...}: crit must be an array of labels", "crit_invalid")
    rej("reject/crit-lists-text-label", "a4012602" + "816161" + VDS + SIZE8, "{1: -7, 2: [\"a\"], ...}: a text string in crit names a label no Forestrie verifier implements, so it is unsupported without being compared with the header's labels; that \"a\" is absent does not make crit invalid (ADR-0075 D3)", "crit_unsupported")
    # reject: vds
    rej("reject/vds-absent", "a201263a0001018c08", "{1: -7, -65933: 8}: vds is required", "vds_unsupported")
    rej("reject/header-empty-map", "a0", "{}: the empty map carries no vds", "vds_unsupported")
    rej("reject/header-empty-bstr", "", "h'': a zero-length protected header is the empty map (RFC 9052 section 3), so it fails as a0 does, with no vds, not as truncated (ADR-0075 D2)", "vds_unsupported")
    rej("reject/vds-half-float-3", "a3012619018bf942003a0001018c08", "{1: -7, 395: 3.0 as a half float, -65933: 8}: vds is the integer 3, not a float equal to it; a value that is not an integer is unsupported, not mismatched", "vds_unsupported")
    rej("reject/vds-tagged", "a3012619018bc1033a0001018c08", "{1: -7, 395: 1(3), -65933: 8}: a tagged 3 is not the integer 3; unsupported, not mismatched", "vds_unsupported")
    rej("reject/vds-2", "a3012619018b023a0001018c08", "{1: -7, 395: 2, -65933: 8}: the trusted vds is 3", "vds_mismatch")
    rej("reject/vds-negative", "a3012619018b223a0001018c08", "{1: -7, 395: -3, -65933: 8}: vds is an unsigned integer, so a negative integer is unsupported, not mismatched (protocol spec section 1.2, item 5)", "vds_unsupported")
    # reject: labels
    rej("reject/text-string-label-length-first-order", "a40126616100" + VDS + SIZE8, "{1: -7, \"a\": 0, 395: 3, -65933: 8}: \"a\" (0x6161) sorts after 0x3a, not by its length", "key_order")
    rej("reject/duplicate-text-label", "a5012619018b033a0001018c08616100616100", "{..., \"a\": 0, \"a\": 0}: a text label twice", "duplicate_key")
    rej("reject/text-labels-out-of-order", "a5012619018b033a0001018c08616200616100", "{..., \"b\": 0, \"a\": 0}: text labels out of bytewise order", "key_order")
    acc("skip/text-label-invalid-utf8", "a4012619018b033a0001018c0861ff00", "{..., tstr(0xff): 0}: a text label is compared by its bytes and not checked as UTF-8 (ADR-0075 D2)")
    rej("reject/indefinite-text-label", "a4012619018b033a0001018c08" + "7f6161ff" + "00", "{..., (_ \"a\"): 0}: a text label has a definite length (ADR-0075 D2)", "indefinite_length")
    rej("reject/text-label-length-not-shortest", "a4012619018b033a0001018c08" + "780161" + "00", "{..., \"a\" with its length as a 1-byte argument (78 01 61): 0}: a text label is in shortest form (ADR-0075 D2), or \"a\" could appear twice, as 61 61 and 78 01 61, in increasing bytewise order", "shortest_form")
    rej("reject/byte-string-label", H[:1] + "4" + H[2:] + "410100", "{..., h'01': 0}: a label is an integer or a text string", "label_type")
    rej("reject/indefinite-array-label", "a4012619018b033a0001018c08" + "9fff" + "00", "{..., [_ ]: 0}: an indefinite-length array is not a label whatever its head; indefinite_length is for the map and a text label only (ADR-0075 D2)", "label_type")
    rej("reject/break-as-label", H[:1] + "4" + H[2:] + "ff00", "{..., break: 0}: a label's major type is checked from its first byte before its head is read, so ff, major type 7, is label_type, not malformed (ADR-0075 D2)", "label_type")
    acc("skip/uint-label-int64-max", "a4012619018b031b7fffffffffffffff00" + SIZE8, "label 2^63-1, the largest label D6.2 accepts, in its bytewise place; it needs an 8-byte argument and exceeds 2^53")
    acc("skip/negative-label-int64-min", "a4012619018b033a0001018c083b7fffffffffffffff00", "label -2^63, the smallest label D6.2 accepts, in its bytewise place")
    rej("reject/uint-label-beyond-int64", "a4012619018b031b800000000000000000" + SIZE8, "label 2^63, in its bytewise place", "key_beyond_int64")
    rej("reject/negative-label-beyond-int64", "a4012619018b033a0001018c083b800000000000000000", "label -2^63-1", "key_beyond_int64")
    # reject: an unread label's value that is not well formed (ADR-0075 D1)
    rej("reject/nested-two-byte-simple-below-32", under7("81f81f"), "{7: [simple(31) in two bytes]}", "malformed")
    rej("reject/break-under-unread-label", under7("ff"), "{7: break}: a break code with nothing open", "malformed")
    rej("reject/break-in-definite-array", under7("9f81ffff"), "{7: [_ [break]]}: the break sits in a definite-length array, so it closes nothing, though an indefinite-length array is open around it", "malformed")
    rej("reject/break-in-tag-in-indefinite-array", under7("9fc1ff"), "{7: [_ 1(break)]}: the break is a tag's content, so it closes nothing, though an indefinite-length array is open around the tag (RFC 8949 Appendix F, a break in a tag)", "malformed")
    rej("reject/indefinite-map-odd-at-break", under7("bf00ff"), "{7: {_ 0: break}}: an indefinite-length map holding a key and no value at its break", "malformed")
    rej("reject/indefinite-bstr-text-chunk", under7("5f6161ff"), "{7: (_ \"a\")} under a byte-string head: a chunk of an indefinite-length string is a definite-length string of the same major type", "malformed")
    rej("reject/indefinite-tstr-bstr-chunk", under7("7f4101ff"), "{7: (_ h'01')} under a text-string head: a byte-string chunk in an indefinite-length text string", "malformed")
    rej("reject/indefinite-bstr-indefinite-chunk", under7("5f5fffff"), "{7: (_ (_ ))}: a chunk is never itself indefinite-length", "malformed")
    rej("reject/indefinite-bstr-truncated-uint-chunk", "a4012619018b033a0001018c08" + "6161" + "5f1a0000", "{..., \"a\": (_ 0x1a 00 00}: in an indefinite-length byte string, a chunk of major type 0 whose 4-byte argument runs past the end of the header. A chunk's major type is checked from its first byte, before its head is read, as the header's and each label's are (ADR-0075 D1, D2), so malformed, not truncated", "malformed")
    rej("reject/uint-additional-info-31", under7("1f"), "{7: 0x1f}: additional information 31 on an unsigned integer", "malformed")
    rej("reject/nint-additional-info-31", under7("3f"), "{7: 0x3f}: additional information 31 on a negative integer", "malformed")
    rej("reject/tag-additional-info-31", under7("df00"), "{7: 0xdf 0x00}: additional information 31 on a tag", "malformed")
    rej("reject/uint-additional-info-28", under7("1c"), "{7: 0x1c}: reserved additional information (28 to 30) under an unread label", "malformed")
    for mt, kind in ((1, "nint"), (2, "bstr"), (3, "tstr"), (4, "array"), (5, "map"), (6, "tag")):
        h = f"{(mt << 5) | 28:02x}"
        rej(f"reject/{kind}-additional-info-28", under7(h), f"{{7: 0x{h}}}: reserved additional information on major type {mt}", "malformed")
    rej("reject/truncated-before-break", "a4012619018b033a0001018c08" + "6161" + "9f00", "{..., \"a\": [_ 0}: the header ends before the break that closes the array", "truncated")
    # reject: encoding of the header itself
    rej("reject/non-shortest-key", "a301261a0000018b033a0001018c08", "key 395 as a 4-byte argument", "shortest_form")
    rej("reject/negative-label-not-shortest", "a3012619018b03" + "3b000000000001018c" + "08", "{1: -7, 395: 3, -65933 as an 8-byte argument: 8}: a negative label is in shortest form too (ADR-0075 D2), though alg's negative value is read by value (D3); read by value, tree-size-2's label could appear twice, as 3a and 3b, in increasing bytewise order", "shortest_form")
    rej("reject/keys-reversed", "a33a0001018c0819018b030126", "keys in descending order", "key_order")
    rej("reject/tree-size-before-vds", "a301263a0001018c0819018b03", "-65933 (0x3a...) before 395 (0x19...)", "key_order")
    rej("reject/two-unread-labels-length-first-order", "a50126200018180019018b033a0001018c08",
        "keys 1, -1 (0x20), 24 (0x1818), 395, -65933: the length-first order of the superseded ADR-0068; bytewise, 0x1818 precedes 0x20", "key_order")
    rej("reject/two-unread-labels-minus-1-before-395", "a50126181800200019018b033a0001018c08",
        "keys 1, 24, -1 (0x20), 395 (0x19...), -65933: -1 must follow 395 bytewise although it is shorter", "key_order")
    rej("reject/duplicate-tree-size-label", "a4012619018b033a0001018c043a0001018c08", "-65933 twice", "duplicate_key")
    rej("reject/trailing-byte", "a3012619018b033a0001018c0800", "one byte after the map", "trailing_bytes")
    rej("reject/under-declared-map", "a2012619018b033a0001018c08", "map(2) carrying three pairs; the third is trailing", "trailing_bytes")
    rej("reject/string-length-beyond-header", "a20126044a0102", "kid bstr declares 10 bytes, 2 remain", "truncated")
    # reject: the tree-size value itself
    rej("reject/tree-size-negative", "a3012619018b033a0001018c27", "-65933: -8", "size_not_uint")
    rej("reject/tree-size-bstr", "a3012619018b033a0001018c4108", "-65933: h'08'", "size_not_uint")
    rej("reject/tree-size-half-float", "a3012619018b033a0001018cf94800", "-65933: 8.0", "size_not_uint")
    rej("reject/tree-size-tagged", "a3012619018b033a0001018cc108", "-65933: 1(8); a tagged item is not an unsigned integer", "size_not_uint")
    rej("reject/tree-size-bignum", "a3012619018b033a0001018cc24108", "-65933: 2(h'08')", "size_not_uint")
    # reject: malformed
    rej("reject/header-map-count-not-shortest", "b803012619018b033a0001018c08", "the protected header's map count as a 1-byte argument", "shortest_form")
    rej("reject/indefinite-map", "bf012619018b033a0001018c08ff", "indefinite-length map", "indefinite_length")
    rej("reject/header-indefinite-array", "9fff", "an empty indefinite-length array, not a map: the header's major type is checked from its first byte before its head is read, so it is malformed, not indefinite_length (ADR-0075 D2)", "malformed")
    rej("reject/header-array-head-not-shortest", "9800", "an empty array with its count as a 1-byte argument, not a map: malformed, not shortest_form, as the type comes before the head (ADR-0075 D2)", "malformed")
    rej("reject/mt7-additional-info-28", "a3012619018b033a0001018cfc", "reserved additional information", "malformed")
    rej("reject/mt7-break-as-value", "a3012619018b033a0001018cff", "break code as a value", "malformed")
    rej("reject/mt7-two-byte-simple-below-32", "a3012619018b033a0001018cf81f", "two-byte simple value 31", "malformed")
    rej("reject/mt7-truncated-float", "a3012619018b033a0001018cf93c", "half float cut off by the header end", "truncated")
    # self-check the rows our encoder can produce
    by = {r["name"]: r["hex"] for r in rows}
    assert len(by) == len(rows), "row names repeat"
    assert by["canonical/size-8"] == hx(protected_header(ALG_ES256, 8))
    assert by["canonical/ks256-size-8"] == hx(protected_header(ALG_KS256, 8))
    assert by["canonical/size-39-1-byte-arg"] == hx(protected_header(ALG_ES256, 39))
    assert by["canonical/size-2^40-8-byte-arg"] == hx(protected_header(ALG_ES256, 1 << 40))
    assert by["skip/two-unread-labels-bytewise-order"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(-1), cbor_int(0)), (cbor_int(24), cbor_int(0))]))
    assert by["skip/text-string-label"] == hx(protected_header(ALG_ES256, 8, [(cbor_tstr("a"), cbor_int(0))]))
    assert by["crit/lists-vds"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(2), cbor_array([cbor_int(LABEL_VDS)]))]))
    assert by["skip/depth-16-arrays"] == under7("81" * 16 + "00")
    assert by["skip/depth-16-indefinite-arrays"] == under7("9f" * 16 + "00" + "ff" * 16)
    assert by["reject/depth-17-indefinite-arrays"] == under7("9f" * 17 + "00" + "ff" * 17)
    assert by["skip/depth-16-indefinite-maps"] == under7("bf00" * 16 + "00" + "ff" * 16)
    assert by["skip/depth-16-empty-indefinite-array"] == under7("81" * 16 + "9fff")
    assert by["skip/depth-16-empty-indefinite-map"] == under7("81" * 16 + "bfff")
    assert by["reject/depth-17-indefinite-maps"] == under7("bf00" * 17 + "00" + "ff" * 17)
    assert by["reject/break-in-tag-in-indefinite-array"] == under7("9fc1ff")
    assert [by[f"reject/{k}-additional-info-28"] for k in ("nint", "bstr", "tstr", "array", "map", "tag")] \
        == [under7(h) for h in ("3c", "5c", "7c", "9c", "bc", "dc")]
    assert by["skip/cwt-claims-keys-out-of-order"] == "a401260fa20263737562016369737319018b033a0001018c08"
    assert by["reject/crit-lists-absent-unimplemented-label"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(2), cbor_array([cbor_int(7)]))]))
    assert by["reject/crit-lists-text-and-absent-label"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(2), cbor_array([cbor_tstr("a"), cbor_int(7)]))]))
    assert by["reject/crit-lists-unimplemented-then-absent-label"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(2), cbor_array([cbor_int(7), cbor_int(4)])), (cbor_int(7), cbor_int(0))]))
    assert by["reject/crit-lists-byte-string"] == hx(protected_header(ALG_ES256, 8, [(cbor_int(2), cbor_array([cbor_bstr(b"a")]))]))
    assert by["read/vds-1-byte-arg"] == H.replace(VDS, "19018b1803")
    assert by["reject/vds-negative"] == H.replace(VDS, "19018b22")
    assert by["reject/negative-label-not-shortest"] == H.replace("3a0001018c", "3b000000000001018c")
    assert by["reject/break-as-label"] == "a4012619018b033a0001018c08ff00"
    assert by["reject/crit-depth-17-arrays"] == "a4012602" + "81" * 17 + "00" + VDS + SIZE8
    # a row's class names its verdict, and no reason ADR-0075 retires survives
    for r in rows:
        cls, result = r["name"].split("/")[0], r["expect"]["result"]
        assert (cls == "reject") == (result == "reject") and (cls == "absent") == (result == "absent"), r["name"]
        assert r["expect"].get("reason") != "invalid_utf8", r["name"]
    return rows


# --------------------------------------------------------------------------
# signed receipts under fixed keys
# --------------------------------------------------------------------------

ES256_PRIV = bytes.fromhex("c1" + "f1" * 31)
KS256_PRIV = bytes.fromhex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")  # Anvil account 0


def es256_signer():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives import hashes
    k = ec.derive_private_key(int.from_bytes(ES256_PRIV, "big"), ec.SECP256R1())
    pub = k.public_key().public_numbers()
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

    def sign(msg):
        der = k.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > n // 2:
            s = n - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big"), r, s

    def verify(msg, r, s):
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        k.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))

    return {"private_hex": hx(ES256_PRIV), "public_x_hex": pub.x.to_bytes(32, "big").hex(), "public_y_hex": pub.y.to_bytes(32, "big").hex()}, sign, verify, n


def ks256_signer():
    from eth_keys import keys
    from eth_hash.auto import keccak
    pk = keys.PrivateKey(KS256_PRIV)
    addr = pk.public_key.to_checksum_address()

    def sign(msg):
        digest = keccak(msg)
        sig = pk.sign_msg_hash(digest)
        r, s, v = sig.r, sig.s, sig.v + 27
        return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v]), digest

    return {"private_hex": hx(KS256_PRIV), "address": addr, "public_x_hex": pk.public_key.to_bytes()[:32].hex(), "public_y_hex": pk.public_key.to_bytes()[32:].hex()}, sign


def receipts(db):
    es_key, es_sign, es_verify, n = es256_signer()
    ks_key, ks_sign = ks256_signer()
    rows, negs = [], []
    pairs = [(0, 1), (7, 8), (4, 7), (7, 15), (26, 39)]
    for s1, s2 in pairs:
        acc, paths = proof_for(db, s1, s2)
        roots, nright = alg.consistent_roots_for_sizes(s1, s2, acc, paths)
        target = [db.get(i) for i in alg.peaks(s2 - 1)]
        right = target[len(roots):]
        payload = b"".join(target)
        proof_b = consistency_proof_bstr(s1, s2, paths, right)
        for alg_id, alg_name in ((ALG_ES256, "ES256"), (ALG_KS256, "KS256")):
            ph = protected_header(alg_id, s2)
            ss = sig_structure(ph, payload)
            if alg_id == ALG_ES256:
                digest = hashlib.sha256(ss).digest()
                sig, r, s = es_sign(ss)
                es_verify(ss, r, s)
                extra = {}
            else:
                sig, digest = ks_sign(ss)
                extra = {"signer_kind": "eoa"}
            rows.append({
                "name": f"{alg_name.lower()}/{s1}-to-{s2}",
                "alg": alg_id, "alg_name": alg_name,
                "tree_size_1": s1, "tree_size_2": s2,
                "protected_header_hex": hx(ph),
                "consistency_proof_hex": hx(proof_b),
                "detached_payload_hex": hx(payload),
                "sig_structure_hex": hx(ss),
                "message_digest_hex": hx(digest),
                "digest_alg": "sha256" if alg_id == ALG_ES256 else "keccak256",
                "signature_hex": hx(sig),
                "receipt_cbor_hex": hx(receipt_cbor(ph, proof_b, sig)),
                **extra,
            })
            if (s1, s2, alg_id) == (7, 8, ALG_ES256):
                rows.append({**rows[-1], "name": "es256/7-to-8-bare-proof",
                             "note": "-2 carries the consistency-proof bstr itself, not an array of one (ADR-0066 D9, kept by ADR-0072 D6.5); accept",
                             "receipt_cbor_hex": hx(receipt_bare_cbor(ph, proof_b, sig))})
    # negatives, ES256 over 7 -> 8
    acc, paths = proof_for(db, 7, 8)
    target = [db.get(i) for i in alg.peaks(7)]
    payload = b"".join(target)
    right = target[len(alg.consistent_roots_for_sizes(7, 8, acc, paths)[0]):]
    proof_b8 = consistency_proof_bstr(7, 8, paths, right)
    # (a) header signed for size 10, proof declares 8: signature valid, sizes disagree
    ph10 = protected_header(ALG_ES256, 10)
    sig10, _, _ = es_sign(sig_structure(ph10, payload))
    negs.append({"name": "reject/signed-size-10-declared-8", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph10), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig10), "receipt_cbor_hex": hx(receipt_cbor(ph10, proof_b8, sig10)),
                 "expect": {"result": "reject", "reason": "signed_size_mismatch"},
                 "note": "the signature verifies over {..., -65933: 10} and this payload; the proof's tree_size_2 is 8"})
    # (a2) the FOR-568 replay: the genuine 7 -> 8 receipt with the proof re-declared as 7 -> 10.
    # Both targets have one right peak, so the fold cannot tell them apart; only the signed size does.
    ph8 = protected_header(ALG_ES256, 8)
    sig8, _, _ = es_sign(sig_structure(ph8, payload))
    proof_b10 = consistency_proof_bstr(7, 10, paths, right)
    negs.append({"name": "reject/replay-7-to-8-declared-7-to-10", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph8), "consistency_proof_hex": hx(proof_b10), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig8), "receipt_cbor_hex": hx(receipt_cbor(ph8, proof_b10, sig8)),
                 "expect": {"result": "reject", "reason": "signed_size_mismatch"},
                 "note": "the FOR-568 substitution: byte-identical paths, right peak and signature, tree_size_2 declared 10; sizes 8 and 10 both take one right peak so the fold accepts either, and only the signed size rejects it"})
    # (b) header without the label, otherwise valid (pre-ADR-0066 sealer)
    ph_old = cbor_map([(cbor_int(LABEL_ALG), cbor_int(ALG_ES256)), (cbor_int(LABEL_VDS), cbor_int(VDS_MMR_CONSISTENCY))])
    sig_old, _, _ = es_sign(sig_structure(ph_old, payload))
    negs.append({"name": "reject/signed-size-absent", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph_old), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig_old), "receipt_cbor_hex": hx(receipt_cbor(ph_old, proof_b8, sig_old)),
                 "expect": {"result": "reject", "reason": "signed_size_missing"},
                 "note": "a valid pre-ADR-0066 receipt: {1: -7, 395: 3} signed over the same payload"})
    # (b2) vds other than the trusted 3 (ADR-0072 D7), otherwise valid
    ph_vds2 = cbor_map([(cbor_int(LABEL_ALG), cbor_int(ALG_ES256)), (cbor_int(LABEL_VDS), cbor_int(2)),
                        (cbor_int(LABEL_TREE_SIZE_2), cbor_int(8))])
    sig_vds2, _, _ = es_sign(sig_structure(ph_vds2, payload))
    negs.append({"name": "reject/vds-2", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph_vds2), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig_vds2), "receipt_cbor_hex": hx(receipt_cbor(ph_vds2, proof_b8, sig_vds2)),
                 "expect": {"result": "reject", "reason": "vds_mismatch"},
                 "note": "{1: -7, 395: 2, -65933: 8} signed over the same payload; the trusted vds is 3 (D7)"})
    # (b2') vds other than 3 on a receipt from the empty tree (ADR-0072 D7): no trusted vds yet,
    # the header's own must be a supported value
    acc0, paths0 = proof_for(db, 0, 1)
    target0 = [db.get(i) for i in alg.peaks(0)]
    payload0 = b"".join(target0)
    right0 = target0[len(alg.consistent_roots_for_sizes(0, 1, acc0, paths0)[0]):]
    proof_b1 = consistency_proof_bstr(0, 1, paths0, right0)
    ph_vds2_empty = cbor_map([(cbor_int(LABEL_ALG), cbor_int(ALG_ES256)), (cbor_int(LABEL_VDS), cbor_int(2)),
                              (cbor_int(LABEL_TREE_SIZE_2), cbor_int(1))])
    sig_vds2_empty, _, _ = es_sign(sig_structure(ph_vds2_empty, payload0))
    negs.append({"name": "reject/vds-2-from-empty", "alg": ALG_ES256, "tree_size_1": 0,
                 "protected_header_hex": hx(ph_vds2_empty), "consistency_proof_hex": hx(proof_b1), "detached_payload_hex": hx(payload0),
                 "signature_hex": hx(sig_vds2_empty), "receipt_cbor_hex": hx(receipt_cbor(ph_vds2_empty, proof_b1, sig_vds2_empty)),
                 "expect": {"result": "reject", "reason": "vds_unsupported"},
                 "note": "{1: -7, 395: 2, -65933: 1} validly signed over the size-1 accumulator; a verifier working from the empty tree has no trusted vds and takes the header's, which must be a supported value (D7)"})
    # (b3) vds absent, otherwise valid
    ph_novds = cbor_map([(cbor_int(LABEL_ALG), cbor_int(ALG_ES256)), (cbor_int(LABEL_TREE_SIZE_2), cbor_int(8))])
    sig_novds, _, _ = es_sign(sig_structure(ph_novds, payload))
    negs.append({"name": "reject/vds-absent", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph_novds), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig_novds), "receipt_cbor_hex": hx(receipt_cbor(ph_novds, proof_b8, sig_novds)),
                 "expect": {"result": "reject", "reason": "vds_unsupported"},
                 "note": "{1: -7, -65933: 8} signed over the same payload; vds is required (D7)"})
    # (c) payload is sha256(concat) rather than the raw concat
    sig_h, _, _ = es_sign(sig_structure(ph8, hashlib.sha256(payload).digest()))
    negs.append({"name": "reject/payload-is-hashed-accumulator", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph8), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig_h), "receipt_cbor_hex": hx(receipt_cbor(ph8, proof_b8, sig_h)),
                 "expect": {"result": "reject", "reason": "signature_invalid"},
                 "note": "signed over sha256(peaks) instead of the raw concatenation (ADR-0046)"})
    # (d) high-s ES256 over the correct structure
    ss8 = sig_structure(ph8, payload)
    sig_ok, r, s = es_sign(ss8)
    s_high = n - s
    sig_high = r.to_bytes(32, "big") + s_high.to_bytes(32, "big")
    negs.append({"name": "reject/es256-high-s", "alg": ALG_ES256, "tree_size_1": 7,
                 "protected_header_hex": hx(ph8), "consistency_proof_hex": hx(proof_b8), "detached_payload_hex": hx(payload),
                 "signature_hex": hx(sig_high), "receipt_cbor_hex": hx(receipt_cbor(ph8, proof_b8, sig_high)),
                 "expect": {"result": "reject", "reason": "signature_malleable"},
                 "note": "mathematically valid ECDSA with s > n/2; verifiers require low-s"})
    return {"es256": es_key, "ks256": ks_key}, rows, negs


def receipt_chains(db):
    """Receipts relaying several consistency proofs under one signature.

    A catch-up over several sealed steps is one receipt carrying one proof
    per step, in fold order. The signature covers the accumulator the last
    step reaches and the protected header carries that step's tree-size-2;
    the intermediate sizes carry no signature of their own, so a verifier
    pins each step by requiring it to start where its predecessor ended, the
    first at the size the verifier already trusts (ADR-0066 D2, D5.4).
    """
    es_key, es_sign, es_verify, n = es256_signer()
    steps = [1, 3, 4, 7]
    rows = []

    proof_bstrs, step_rows = [], []
    for s1, s2 in zip(steps, steps[1:]):
        acc, paths = proof_for(db, s1, s2)
        roots, _ = alg.consistent_roots_for_sizes(s1, s2, acc, paths)
        target = [db.get(i) for i in alg.peaks(s2 - 1)]
        proof_bstrs.append(consistency_proof_bstr(s1, s2, paths, target[len(roots):]))
        step_rows.append({"tree_size_1": s1, "tree_size_2": s2})

    final = [db.get(i) for i in alg.peaks(steps[-1] - 1)]
    payload = b"".join(final)
    ph = protected_header(ALG_ES256, steps[-1])
    ss = sig_structure(ph, payload)
    sig, r, s = es_sign(ss)
    es_verify(ss, r, s)

    def row(name, header, proofs, signature, expect, note, **extra):
        return {
            "name": name, "alg": ALG_ES256, "alg_name": "ES256",
            "trusted_tree_size_1": steps[0],
            "protected_header_hex": hx(header),
            "consistency_proofs_hex": [hx(b) for b in proofs],
            "detached_payload_hex": hx(payload),
            "signature_hex": hx(signature),
            "receipt_cbor_hex": hx(receipt_chain_cbor(header, proofs, signature)),
            "expect": expect, "note": note, **extra,
        }

    rows.append(row(
        "accept/chain-1-3-4-7", ph, proof_bstrs, sig,
        {"result": "accept", "tree_size_2": steps[-1]},
        "three sealed steps relayed under one signature; folding them in order from the accumulator of size 1 reaches the accumulator of size 7, which is the detached payload",
        steps=step_rows,
        sig_structure_hex=hx(ss), message_digest_hex=hx(hashlib.sha256(ss).digest()),
        digest_alg="sha256"))

    # The middle step declares an origin one node below where its predecessor
    # ended: two extensions that do not join, presented as one chain.
    s1_bad = steps[1] - 1
    acc, paths = proof_for(db, steps[1], steps[2])
    roots, _ = alg.consistent_roots_for_sizes(steps[1], steps[2], acc, paths)
    target = [db.get(i) for i in alg.peaks(steps[2] - 1)]
    gapped = list(proof_bstrs)
    gapped[1] = consistency_proof_bstr(s1_bad, steps[2], paths, target[len(roots):])
    broken_steps = [dict(x) for x in step_rows]
    broken_steps[1]["tree_size_1"] = s1_bad
    rows.append(row(
        "reject/chain-middle-step-off-by-one", ph, gapped, sig,
        {"result": "reject", "reason": "chain_not_contiguous"},
        f"the first step ends at size {steps[1]} and the second declares size {s1_bad} as its origin; the paths and the signature are the genuine ones, and only the comparison with the previous step rejects it",
        steps=broken_steps))

    # The signature of the genuine two-step receipt to size 4, relayed with
    # the third step appended: the signed size is an intermediate step's.
    middle = [db.get(i) for i in alg.peaks(steps[2] - 1)]
    ph_mid = protected_header(ALG_ES256, steps[2])
    sig_mid, _, _ = es_sign(sig_structure(ph_mid, b"".join(middle)))
    rows.append(row(
        "reject/chain-signed-size-is-an-intermediate-step", ph_mid, proof_bstrs, sig_mid,
        {"result": "reject", "reason": "signed_size_mismatch"},
        f"a genuine receipt for {steps[0]} -> {steps[2]} with the {steps[2]} -> {steps[-1]} step appended under its signature; the signed tree-size-2 is {steps[2]} where the last step declares {steps[-1]}, so the accumulator the chain reaches is unsigned",
        steps=step_rows,
        detached_payload_hex=hx(b"".join(middle))))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--known-answers")
    a = ap.parse_args()
    db, tree, sizes = build_tree()
    if a.known_answers:
        check_against_known_answers(tree, a.known_answers)
    pairs = [pair_row(db, s1, s2) for s1 in [0] + sizes for s2 in sizes if s2 > s1]
    keys, rcpts, rneg = receipts(db)
    chains = receipt_chains(db)
    out = {
        "version": 3,
        "description": "Checkpoint receipt of consistency KAT over the canonical 39-node MMR of draft-ietf-scitt-receipts-mmr-profile-01 (the working group's known-answer tree): tree, size-driven fold (consistent_roots_for_sizes), rejected proof shapes, protected-header classes (protocol ADR-0072 D6 as ADR-0075 amends it, and D7), and signed receipts under fixed test keys.",
        "generator": "robinbryce/merkle-mountain-range-proofs scripts/gen_checkpoint_receipt_kat39.py",
        "conventions": {
            "hex": "unprefixed lowercase",
            "sizes": "node counts; MMR(size) has size nodes; tree_size_1 = 0 is the empty origin",
            "protected_header": "deterministic CBOR map {1: alg, 395: 3, -65933: tree_size_2}, keys in the bytewise lexicographic order of their encodings (RFC 8949 section 4.2.1)",
            "header_verdicts": "decode under protocol ADR-0072 D6 as ADR-0075 amends it: the major type of the header, of each label and of each chunk of an indefinite-length string checked from its first byte before its head is read, so a header that is not a map is malformed, a label that is neither an integer nor a text string is label_type, and a chunk that is not a definite-length string of its string's major type is malformed, whatever the head holds (ADR-0075 D1, D2); the map head definite and in shortest form, the map filling the protected byte string; each label in shortest form, an integer within int64 or a definite-length text string, compared by its bytes and never checked as UTF-8, the labels strictly increasing in bytewise order (ADR-0075 D2); the value of every label stepped over, checked only as well-formed CBOR (RFC 8949 section 3 and Appendix F) nesting at most 16 deep, the value at depth 0, an indefinite-length array or map counting as its definite form does and the chunks of an indefinite-length string adding no depth (D1); a value the verifier reads (alg, crit, vds, tree-size-2) read by value, whatever its encoding (D3). Then compare vds with the trusted value 3 (ADR-0072 D7; a missing vds, or a value that is not an unsigned integer, such as a float, a tagged 3 or a negative integer, is vds_unsupported, and only an unsigned integer other than 3 is vds_mismatch), then read crit (label 2) with labels 1, 395 and -65933 implemented (crit must be a non-empty array, definite or indefinite, of integer labels each present in the header or text strings, then every listed label must be implemented; a text string names a label no Forestrie verifier implements, so it is unsupported and never compared with the header's labels), then read tree-size-2 (-65933); the label-type rule (an integer or a text string) applies only to the labels of the protected header, never to map keys below an unread label, and the int64 rule likewise applies only to those labels, never to an integer below an unread label; each reject row has one defect",
            "detached_payload": "raw concatenation of the accumulator peaks of tree_size_2, descending height, no framing",
            "sig_structure": "['Signature1', bstr(protected), bstr(''), bstr(payload)] as CBOR",
            "es256": "ECDSA P-256 over sha256(sig_structure); signature r||s, 64 bytes, low-s",
            "ks256": "ECDSA secp256k1 over keccak256(sig_structure); signature r||s||v, 65 bytes, v in {27, 28}; verifier recovers the address",
            "trusted_vds": "receipt rows with tree_size_1 > 0 assume the verifier already trusts vds 3 (D7); a receipt with tree_size_1 = 0 has no trusted vds, the header's must be a supported value",
            "receipt": "CBOR tag 18 [bstr(protected), {396: {-2: [bstr(consistency_proof)]}}, null, bstr(signature)]; the array of one, the form every sealed checkpoint carries and the form the receipts and receipt_negatives rows pin. A verifier accepts both forms; a producer writes the array. The bare form {-2: bstr(consistency_proof)} (protocol ADR-0066 D9) is pinned by the one receipts row es256/7-to-8-bare-proof",
            "receipt_chain": "CBOR tag 18 [bstr(protected), {396: {-2: [bstr(consistency_proof), ...]}}, null, bstr(signature)]; the draft's consistency-proofs = [ + consistency-proof ], one proof per sealed step in fold order, carried by the receipt_chains rows. An empty array is not a receipt of consistency and is rejected. A chain is the same form with more than one proof",
            "consistency_proof": "bstr(CBOR [tree_size_1, tree_size_2, [[bstr path node]...], [bstr right peak]...])",
        },
        "tree": tree,
        "consistency_pairs": pairs,
        "consistency_negatives": negatives(db),
        "protected_headers": header_rows(),
        "keys": keys,
        "receipts": rcpts,
        "receipt_negatives": rneg,
        "receipt_chains": chains,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")
    print(f"pairs={len(pairs)} negatives={len(out['consistency_negatives'])} headers={len(out['protected_headers'])} receipts={len(rcpts)} receipt_negatives={len(rneg)} receipt_chains={len(chains)}", file=sys.stderr)


if __name__ == "__main__":
    main()
