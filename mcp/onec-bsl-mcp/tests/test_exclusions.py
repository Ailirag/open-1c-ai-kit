import pytest
from onec_bsl_mcp.exclusions import scope_exclusions


def test_scope_exclusions_prunes_unrelated_subtrees():
    all_bsl = [
        "CommonModules/ModA/Ext/Module.bsl",
        "CommonModules/ModB/Ext/Module.bsl",
        "Catalogs/Items/Ext/ObjectModule.bsl",
        "Catalogs/Items/Forms/ItemForm/Ext/Form/Module.bsl",
    ]
    selected = ["CommonModules/ModA/Ext/Module.bsl"]
    excluded = scope_exclusions(all_bsl, selected)
    assert "**/Catalogs/" in excluded
    assert "**/CommonModules/ModB/" in excluded
    assert all("ModA" not in e for e in excluded)


def test_scope_exclusions_rejects_empty_or_unsafe():
    with pytest.raises(ValueError):
        scope_exclusions(["CommonModules/A/Module.bsl"], [])
    with pytest.raises(ValueError):
        scope_exclusions(["CommonModules/A*B/Module.bsl"], ["CommonModules/A*B/Module.bsl"])
