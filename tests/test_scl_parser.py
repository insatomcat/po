# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Characterization tests for the SCL data set parser (mms/scl_parser.py)."""

from __future__ import annotations

from conftest import DATA_DIR

from mms.scl_parser import parse_scl_data_set_members, parse_scl_data_set_members_with_components

SCL = DATA_DIR / "minimal_ied.scl.xml"
MEMBERS = ["Pos.stVal", "TotW.mag", "A.phsA"]


def test_data_set_members_and_keys() -> None:
    labels = parse_scl_data_set_members(SCL)
    assert labels == {
        "IED1LD0/LLN0$DS1": MEMBERS,  # the MMS reference
        "IED1/LLN0$DS1": MEMBERS,
        "IED1_1LD0/LLN0$DS1": MEMBERS,  # naming used by the VMC7 IED
        "IED1/LD0$DS1": MEMBERS,
        "IED1_1LD0/LD0$DS1": MEMBERS,
    }


def test_components_and_enums() -> None:
    _, components, enums = parse_scl_data_set_members_with_components(SCL)
    assert components["IED1/LLN0$DS1"] == {"TotW.mag": ["f"], "A.phsA": ["cVal", "q", "t"]}
    assert enums["IED1/LLN0$DS1"] == {"Pos.stVal": {0: "intermediate", 1: "off", 2: "on", 3: "bad"}}
