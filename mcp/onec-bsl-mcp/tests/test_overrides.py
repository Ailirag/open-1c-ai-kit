from pathlib import Path
from onec_bsl_mcp.overrides import scan_extension_overrides


def test_scan_extension_overrides_detects_double_instead_and_no_false_collision(tmp_path: Path):
    ext1 = tmp_path / "ExtOne" / "Documents" / "Order" / "Ext"
    ext2 = tmp_path / "ExtTwo" / "Documents" / "Order" / "Ext"
    ext3 = tmp_path / "ExtTwo" / "Catalogs" / "Goods" / "Ext"
    ext1.mkdir(parents=True)
    ext2.mkdir(parents=True)
    ext3.mkdir(parents=True)

    (ext1 / "ObjectModule.bsl").write_text(
        '&Вместо("ПередЗаписью")\nПроцедура Ext1_ПередЗаписью(Отказ)\nКонецПроцедуры\n',
        encoding="utf-8",
    )
    (ext2 / "ObjectModule.bsl").write_text(
        '&Вместо("ПередЗаписью")\nПроцедура Ext2_ПередЗаписью(Отказ)\nКонецПроцедуры\n',
        encoding="utf-8",
    )
    (ext3 / "ObjectModule.bsl").write_text(
        '&Вместо("ПередЗаписью")\nПроцедура Goods_ПередЗаписью(Отказ)\nКонецПроцедуры\n',
        encoding="utf-8",
    )

    res = scan_extension_overrides(tmp_path)
    assert res["totalInterceptors"] == 3
    assert res["conflictsCount"] == 1
    assert res["conflicts"][0]["severity"] == "critical"
    assert res["conflicts"][0]["moduleScope"] == "Documents/Order/Ext/ObjectModule.bsl"
