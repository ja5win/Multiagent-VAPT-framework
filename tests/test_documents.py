"""Company document upload and session KB isolation tests."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from org_rag_phase1.src.index import get_collection, index_chunks, index_stats
from vapt_app import documents as docmod
from vapt_app.state import PipelineError, PipelineState

OFFLINE_LLM = "http://127.0.0.1:9/v1"
OFFLINE_MODEL = "offline-test"


def _chunk(chunk_id: str, text: str, source_type: str = "policy") -> dict:
    return {
        "chunk_id": chunk_id,
        "chunk_text": text,
        "source_file": f"{chunk_id}.txt",
        "source_type": source_type,
        "business_unit": "engineering",
        "asset_criticality": "medium",
        "compliance_scope": "none",
        "authority_level": "advisory",
        "chunk_index": 0,
        "total_chunks": 1,
    }


def test_upload_analyse_builds_session_kb(tmp_path: Path, index_env, monkeypatch) -> None:
    state = PipelineState.create(
        base_dir=tmp_path, target="10.10.10.10", scope_hosts=["10.10.10.10"],
        mode="company", company="Acme Bank",
    )
    docmod.reset_workspace(state)
    saved = docmod.save_uploaded_document(
        state, "security_policy.txt",
        b"Acme Bank security policy: PCI-DSS applies to payment systems.",
    )
    assert saved["filename"] == "security_policy.txt"
    assert saved["chars"] > 0

    def fake_classify(filename, text, company, *args, **kwargs):
        return {
            "source_type": "policy", "business_unit": "engineering",
            "asset_criticality": "high", "compliance_scope": "PCI-DSS",
            "authority_level": "mandatory", "title": "Security Policy",
            "summary": "PCI-DSS applies to payment systems.",
            "confidence": 0.9, "method": "llm",
        }

    monkeypatch.setattr(docmod, "classify_document", fake_classify)
    monkeypatch.setattr(docmod, "_company_brief", lambda *args, **kwargs: "Acme brief")
    analysis = docmod.analyse_documents(state, OFFLINE_LLM, OFFLINE_MODEL, "")

    assert analysis["status"] == "done"
    assert analysis["progress"] == 100
    assert analysis["company_brief"] == "Acme brief"
    assert analysis["documents"][0]["source_type"] == "policy"
    assert state.data["kb_ready"] is True
    assert index_stats(state.data["kb_collection"])["total_chunks"] > 0

    sidecar = Path(state.dir) / "documents" / "raw" / f"{saved['raw_name']}.meta.json"
    meta = json.loads(sidecar.read_text())
    assert meta["source_type"] == "policy"
    assert meta["compliance_scope"] == "PCI-DSS"
    assert meta["source_file"] == saved["raw_name"]


def test_extract_pdf_and_docx_text(tmp_path: Path) -> None:
    from reportlab.pdfgen import canvas

    pdf = tmp_path / "policy.pdf"
    c = canvas.Canvas(str(pdf))
    c.drawString(72, 720, "Acme PDF security policy")
    c.save()
    assert "Acme PDF security policy" in docmod.extract_text(pdf)

    docx = tmp_path / "policy.docx"
    xml = ("<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'>"
           "<w:body><w:p><w:r><w:t>Acme DOCX security policy</w:t></w:r></w:p>"
           "</w:body></w:document>")
    with zipfile.ZipFile(docx, "w") as zf:
        zf.writestr("word/document.xml", xml)
    assert "Acme DOCX security policy" in docmod.extract_text(docx)


def test_named_collections_are_isolated(index_env) -> None:
    index_chunks([_chunk("a1", "alpha policy")], collection_name="org_alpha")
    index_chunks([_chunk("b1", "beta policy")], collection_name="org_beta")

    assert index_stats("org_alpha")["total_chunks"] == 1
    assert index_stats("org_beta")["total_chunks"] == 1
    assert get_collection("org_alpha") is not get_collection("org_beta")

    from org_rag_phase1.src.index import reset_collection
    reset_collection("org_alpha")
    assert index_stats("org_alpha")["total_chunks"] == 0
    assert index_stats("org_beta")["total_chunks"] == 1


def test_company_mode_requires_kb_before_stage_one(tmp_path: Path) -> None:
    state = PipelineState.create(
        base_dir=tmp_path, target="10.10.10.10", scope_hosts=["10.10.10.10"],
        mode="company", company="Acme Bank",
    )
    assert state.data["context_enabled"] is True
    with pytest.raises(PipelineError, match="upload and analyse"):
        state.begin_run(1)
    state.data["kb_ready"] = True
    state.begin_run(1)
    assert state.stage(1)["status"] == "running"


def test_heuristic_metadata_prefers_document_role() -> None:
    from org_rag_phase1.config import RAW_DIR

    cases = {
        "midfield_assets_applications.txt": "asset",
        "midfield_assets_infra.txt": "asset",
        "midfield_app_quickpay.txt": "asset",
        "midfield_prior_findings.txt": "intel",
        "midfield_policy_security.txt": "policy",
        "midfield_topology.txt": "topology",
    }
    for filename, expected in cases.items():
        text = (RAW_DIR / filename).read_text(encoding="utf-8")
        meta = docmod.heuristic_metadata(filename, text)
        assert meta["source_type"] == expected, (filename, meta["source_type"])


def test_heuristic_metadata_extracts_compliance_mentions() -> None:
    from org_rag_phase1.config import RAW_DIR

    policy = docmod.heuristic_metadata(
        "midfield_policy_security.txt",
        (RAW_DIR / "midfield_policy_security.txt").read_text(encoding="utf-8"))
    assert "ISO-27001" in policy["compliance_scope"]
    assert "DPDP" in policy["compliance_scope"]
    assets = docmod.heuristic_metadata(
        "midfield_assets_applications.txt",
        (RAW_DIR / "midfield_assets_applications.txt").read_text(encoding="utf-8"))
    assert "PCI-DSS" in assets["compliance_scope"]
    assert "SOC-2" in assets["compliance_scope"]
