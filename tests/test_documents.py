"""Company document upload, session KB isolation and evaluation mode tests."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from org_rag_phase1.src.index import get_collection, index_chunks, index_stats
from vapt_app import agents as agents_mod
from vapt_app import documents as docmod
from vapt_app.agents import run_stage
from vapt_app.report import render_markdown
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


def test_evaluation_stage_three_never_retrieves(tmp_path: Path, monkeypatch) -> None:
    state = PipelineState.create(
        base_dir=tmp_path, target="10.10.14.5", scope_hosts=["10.10.14.5"],
        mode="evaluation", machine_name="Example",
    )
    assert state.data["context_enabled"] is False
    assert state.data["kb_collection"] == ""

    state.begin_run(1)
    state.finish_run(1, "recon", [{"type": "open_port", "port": 443}])
    state.approve(1)
    state.begin_run(2)
    state.finish_run(2, "scan", [{
        "type": "missing_header", "title": "Missing security header",
        "severity": "low", "port": 443,
    }])
    state.approve(2)

    def boom(*args, **kwargs):
        raise AssertionError("evaluation mode must not retrieve organizational context")

    monkeypatch.setattr(agents_mod, "retrieve_org_context", boom)
    events: list[tuple[str, dict]] = []
    result = run_stage(state, 3, OFFLINE_LLM, OFFLINE_MODEL,
                       lambda kind, payload: events.append((kind, payload)))

    assert "error" not in result, result
    assert result["ranking_mode"] == "context-blind-evaluation"
    assert result["retrieval"] == {}
    assert result["aware_ranking"]


def test_evaluation_report_is_labelled_and_includes_writeup(tmp_path: Path) -> None:
    state = PipelineState.create(
        base_dir=tmp_path, target="10.10.14.5", scope_hosts=["10.10.14.5"],
        mode="evaluation", machine_name="Example",
    )
    state.data["writeup"] = "HTB writeup: initial access through the exposed app."
    md = render_markdown(state, {}, narrative="")
    text = md.read_text()
    assert "# HackTheBox Evaluation Report" in text
    assert "Prioritization (evaluation baseline)" in text
    assert "Evaluation writeup reference" in text
    assert "initial access" in text
