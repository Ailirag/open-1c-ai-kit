from onec_stand_mcp.server import mcp


def test_stand_mcp_tools_registered():
    tools = {t.name for t in mcp._tool_manager.list_tools()}
    assert tools == {
        "stand_list",
        "stand_health",
        "stand_query",
        "stand_exec_bsl",
        "stand_eventlog_tail",
        "stand_publish_odata",
    }
