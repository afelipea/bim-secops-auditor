# BIM SecOps Auditor (`bim-secops-auditor`)

[![BIM DevSecOps Quality & Security Gate](https://github.com/afelipea/bim-secops-auditor/actions/workflows/secops-pipeline.yml/badge.svg)](https://github.com/afelipea/bim-secops-auditor/actions/workflows/secops-pipeline.yml)

**Zero-Trust CI/CD Quality & Security Gate for AEC / BIM Data Pipelines.**

`bim-secops-auditor` automates **ISO 19650-2 naming compliance**, **SHA-256 cryptographic integrity verification**, and **sensitive metadata leak detection** across IFC models before promotion into a Common Data Environment (CDE).

## Quickstart

```bash
docker build -t bim-secops-auditor .
docker run --rm -v $(pwd)/models:/models bim-secops-auditor /models/MNT01-ARC-ZZ-01-M3-S-0001.ifc
```
