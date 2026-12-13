from __future__ import annotations

import glob
import os
from pathlib import Path

import pytest
import yara

from samples import NEGATIVE, POSITIVE, build_pe_samples

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = sorted(glob.glob(str(ROOT / "yara" / "*.yar")))


@pytest.fixture(scope="module")
def rules():
    return yara.compile(filepaths={Path(f).stem: f for f in RULE_FILES})


def rule_names() -> list[str]:
    names = []
    for f in RULE_FILES:
        names += [r.identifier for r in yara.compile(filepath=f)]
    return names


def matched(rules, data: bytes) -> set[str]:
    return {m.rule for m in rules.match(data=data)}


def test_every_rule_has_metadata_and_a_positive_sample():
    for f in RULE_FILES:
        for r in yara.compile(filepath=f):
            for key in ("description", "author", "date", "mitre_attack"):
                assert key in r.meta, f"{r.identifier}: missing meta {key}"
    pe_rules = {"PE_Persistence_Run_Key", "PE_Download_And_Execute", "PE_Classic_Process_Injection", "PE_Keylogger_APIs"}
    missing = set(rule_names()) - set(POSITIVE) - pe_rules
    assert not missing, f"rules without a positive sample: {missing}"


@pytest.mark.parametrize("rule,name,data", [(r, n, d) for r, samples in POSITIVE.items() for n, d in samples])
def test_positive(rules, rule, name, data):
    assert rule in matched(rules, data), f"{rule} did not match {name}"


@pytest.mark.parametrize("rule,name,data", [(r, n, d) for r, samples in NEGATIVE.items() for n, d in samples])
def test_near_miss(rules, rule, name, data):
    assert rule not in matched(rules, data), f"{rule} matched near miss {name}"


def test_samples_match_only_their_own_rule(rules):
    for rule, samples in POSITIVE.items():
        for name, data in samples:
            extra = matched(rules, data) - {rule}
            # the hidden-window rule legitimately overlaps with PowerShell cradles
            extra -= {"Script_Hidden_Window_Office_Lolbin_Chain", "Script_PowerShell_Download_And_Execute",
                      "Script_PowerShell_Encoded_Download_Cradle"}
            assert not extra, f"{name}: unexpected {extra}"


PE = build_pe_samples()


@pytest.mark.skipif(not PE, reason="MinGW-w64 not installed")
@pytest.mark.parametrize("name", sorted(PE))
def test_pe_samples(rules, name):
    data, expected = PE[name]
    assert matched(rules, data) == set(expected)


def benign_corpus(limit: int = 1500):
    """System binaries, shared libraries and Python sources: none of these should match."""
    roots = ["/usr/bin", "/usr/sbin", "/usr/lib/x86_64-linux-gnu", os.path.dirname(os.__file__)]
    count = 0
    for root in roots:
        for dirpath, _, files in os.walk(root):
            for f in sorted(files):
                p = os.path.join(dirpath, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                try:
                    if os.path.getsize(p) > 16 << 20:
                        continue
                except OSError:
                    continue
                yield p
                count += 1
                if count >= limit:
                    return


def test_no_matches_on_benign_system_files(rules):
    hits = []
    scanned = 0
    for p in benign_corpus():
        try:
            for m in rules.match(p, timeout=30):
                hits.append(f"{m.rule}: {p}")
        except yara.Error:
            continue
        scanned += 1
    assert scanned > 200
    assert not hits, "false positives:\n" + "\n".join(hits[:30])
