"""Does Batfish fully understand the configs, and are they internally consistent?"""
from __future__ import annotations


def _md(df, cols, limit=15) -> str:
    return df[cols].head(limit).to_markdown(index=False) if len(df) else ""


# Management-plane lines Batfish's EOS grammar doesn't model. They don't affect forwarding,
# so they are accepted explicitly. ANY other unrecognized line fails the build.
KNOWN_MGMT_LINES = (
    "username ",               # local admin account
)


def test_all_configs_parse(bf, report):
    status = bf.q.fileParseStatus().answer().frame()
    assert not status["File_Format"].isin(["UNKNOWN"]).any(), "Batfish could not detect the vendor"
    hard = status[status["Status"].isin(["FAILED", "EMPTY", "UNKNOWN"])]
    assert hard.empty, f"files failed to parse: {list(hard['File_Name'])}"

    warn = bf.q.parseWarning().answer().frame()
    unexpected = warn[~warn["Text"].str.strip().str.startswith(KNOWN_MGMT_LINES)]
    if len(unexpected):
        report("### Config lines Batfish does not understand\n"
               + _md(unexpected, ["Filename", "Line", "Text"]))
    assert unexpected.empty, f"{len(unexpected)} unrecognized config line(s) outside the management plane"


def test_no_undefined_references(bf, report):
    df = bf.q.undefinedReferences().answer().frame()
    if len(df):
        report("### Undefined references\n" + _md(df, ["File_Name", "Struct_Type", "Ref_Name", "Context"]))
    assert df.empty, "config references something that is not defined (e.g. a missing ACL)"


def test_no_unreachable_acl_lines(bf, report):
    df = bf.q.filterLineReachability().answer().frame()
    if len(df):
        report("### ACL lines that can never match (shadowed)\n"
               + _md(df, ["Sources", "Unreachable_Line", "Blocking_Lines", "Reason"]))
    assert df.empty, "some ACL lines are shadowed by earlier lines"


def test_ospf_sessions_established(bf, report):
    df = bf.q.ospfSessionCompatibility().answer().frame()
    bad = df[df["Session_Status"] != "ESTABLISHED"]
    if len(bad):
        report("### OSPF sessions that will not come up\n"
               + _md(bad, ["Interface", "Remote_Interface", "Session_Status"]))
    assert len(df) > 0, "no OSPF sessions found"
    assert bad.empty, "some OSPF adjacencies would not form"


def test_no_forwarding_loops(bf):
    assert bf.q.detectLoops().answer().frame().empty
