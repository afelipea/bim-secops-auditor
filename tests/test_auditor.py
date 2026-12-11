from pathlib import Path
import ifcopenshell
from src.auditor import audit_ifc_model


def _create_sample_ifc(path: Path, leak_email: bool = False) -> None:
    ifc = ifcopenshell.file(schema="IFC4")
    ifc.create_entity("IfcProject", GlobalId=ifcopenshell.guid.new(), Name="MNT01")
    if leak_email:
        prop = ifc.create_entity(
            "IfcPropertySingleValue",
            Name="AuthorInternalContact",
            NominalValue=ifc.create_entity("IfcText", "lead.engineer@internal-corp.local"),
        )
        ifc.create_entity(
            "IfcPropertySet",
            GlobalId=ifcopenshell.guid.new(),
            Name="Pset_Custom",
            HasProperties=[prop],
        )
    ifc.write(str(path))


def test_compliant_clean_model(tmp_path: Path):
    model_file = tmp_path / "MNT01-ARC-ZZ-01-M3-S-0001.ifc"
    _create_sample_ifc(model_file, leak_email=False)
    report = audit_ifc_model(model_file)
    assert report.passed is True
    assert report.iso_19650_compliant is True
    assert len(report.security_findings) == 0


def test_non_compliant_and_leaky_model(tmp_path: Path):
    model_file = tmp_path / "Modelo_Final_V2.ifc"
    _create_sample_ifc(model_file, leak_email=True)
    report = audit_ifc_model(model_file)
    assert report.passed is False
    assert report.iso_19650_compliant is False
    assert any("ISO-19650-NAMING" in f for f in report.security_findings)
    assert any("PSET-LEAK" in f for f in report.security_findings)
