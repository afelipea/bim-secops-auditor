import hashlib
import re
from pathlib import Path
from typing import List
import ifcopenshell
from pydantic import BaseModel

ISO_19650_REGEX = re.compile(
    r"^[A-Z0-9]{2,6}-[A-Z0-9]{2,6}-[A-Z0-9]{2}-[A-Z0-9]{2}-[A-Z0-9]{2}-[A-Z]{1,2}-[0-9]{4}$"
)

SENSITIVE_PATTERNS = [
    re.compile(r"[a-zA-Z]:\\Users\\[^\s\"']+", re.IGNORECASE),
    re.compile(r"/Users/[^\s\"']+", re.IGNORECASE),
    re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
]


class AuditReport(BaseModel):
    file_name: str
    sha256_hash: str
    iso_19650_compliant: bool
    ifc_schema: str
    total_elements: int
    security_findings: List[str]
    passed: bool


def compute_sha256(file_path: Path) -> str:
    sha256 = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def audit_ifc_model(file_path: Path) -> AuditReport:
    if not file_path.exists():
        raise FileNotFoundError(f"Model file not found: {file_path}")

    stem = file_path.stem
    iso_compliant = bool(ISO_19650_REGEX.match(stem))
    file_hash = compute_sha256(file_path)

    model = ifcopenshell.open(str(file_path))
    schema = model.schema
    elements = model.by_type("IfcProduct")
    findings: List[str] = []

    if not iso_compliant:
        findings.append(
            f"ISO-19650-NAMING: '{stem}' violates PRJ-ORG-VOL-LVL-TYP-ROL-NUM convention."
        )

    for owner in model.by_type("IfcOwnerHistory"):
        raw_info = str(owner.get_info())
        for pattern in SENSITIVE_PATTERNS:
            for match in pattern.findall(raw_info):
                findings.append(f"METADATA-LEAK: Sensitive string in OwnerHistory -> {match}")

    for prop in model.by_type("IfcPropertySingleValue"):
        val = str(prop.NominalValue.wrappedValue) if prop.NominalValue else ""
        for pattern in SENSITIVE_PATTERNS:
            for match in pattern.findall(val):
                findings.append(f"PSET-LEAK: Sensitive string in '{prop.Name}' -> {match}")

    passed = iso_compliant and len(findings) == 0

    return AuditReport(
        file_name=file_path.name,
        sha256_hash=file_hash,
        iso_19650_compliant=iso_compliant,
        ifc_schema=schema,
        total_elements=len(elements),
        security_findings=findings,
        passed=passed,
    )
