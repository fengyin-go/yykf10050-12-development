"""S11 受控报告包验收场景测试。

覆盖任务书的全部硬性不变量：
1. 保密附件含唯一短语 XY-SECRET；内外两份报告分离；
2. 外发包、交付文件、失败回执、错误响应均不含 XY-SECRET；
3. 对外报告保留获准摘要与可引用结论；结论编号可在人工复核回查原依据；
4. 领取管线分步留痕，交付凭据取得步骤可记录；
5. 领取在途回收的竞态顺序可查；回收生效后重新领取被拦截；
6. 失败回执可回查外发范围；
7. 补录保密意见只进内部版本，外发包/既有签发范围不混入新意见。
"""
from __future__ import annotations

import json
import threading
import uuid

import pytest

from app.main import app
from app.services import SERVICES, controlled_package_service as singleton
from app.services.controlled_package import ControlledPackageService
from app.services.controlled_security import SECRET_MARKER, ControlledError

MARKER = SECRET_MARKER
OPINION_PHRASE = "XY-NEW-LEGAL-OPINION-9F3K2"


# ---------------------------------------------------------------------------
# 辅助构造
# ---------------------------------------------------------------------------

def unique_tag() -> str:
    return uuid.uuid4().hex[:8].upper()


def create_review_basis(tag: str, *, marker: bool = True) -> dict:
    """在既有“人工复核”模块登记一条含原文依据的复核记录。"""
    review_no = f"REVI-S11-{tag}"
    opinion = (
        f"复核确认合同原文存在特殊保密安排 {MARKER}，"
        f"结论 CONC-{tag} 引用该依据。"
        if marker else f"复核确认结论 CONC-{tag} 的一般依据。"
    )
    entry, missing = SERVICES["review"].create_entry({
        "复核编号": review_no,
        "原评估结果": f"RISK-S11-{tag} 违约金风险评估",
        "复核意见": opinion,
        "最终结论": f"高风险结论 CONC-{tag} 成立，建议调整违约金条款",
        "负责人": "法务复核员",
        "附注": "保密材料",
    })
    assert entry is not None and not missing
    return {"review": entry, "review_no": review_no}


def build_scenario(service: ControlledPackageService, tag: str | None = None) -> dict:
    """在给定服务上构造完整 S11 场景，返回所有聚合 id。"""
    tag = tag or unique_tag()
    basis = create_review_basis(tag)
    review_no = basis["review_no"]

    package = service.create_package({
        "report_no": f"REPO-S11-{tag}",
        "title": f"S11 分范围风险报告-{tag}",
        "operator": "法务负责人",
        "attachment": {
            "title": f"保密附件-{tag}",
            "content": (
                f"保密附件原文（{tag}）：本附件记载合同谈判底线与特殊条款，"
                f"唯一追踪短语 {MARKER} 出现在此原文中，严禁外发。"
            ),
            "classification": "保密",
        },
        "summaries": [
            {"id": f"SUM-{tag}-1", "text": f"获准摘要-{tag}：违约金条款风险等级为高，建议下调封顶比例。",
             "approved": True},
            {"id": f"SUM-{tag}-2", "text": f"未获准摘要-{tag}：内部谈判底线与让步空间，不得共享。",
             "approved": False},
        ],
        "conclusions": [
            {"id": f"CONC-{tag}-1", "text": f"可引用结论-{tag}-1：违约金封顶过高，存在司法调减风险。",
             "basis_ref": review_no, "basis_type": "review"},
            {"id": f"CONC-{tag}-2", "text": f"可引用结论-{tag}-2：缺少不可抗力约定，建议补充。",
             "basis_ref": review_no, "basis_type": "review"},
        ],
        "opinions": [
            {"author": "内部法务", "content": f"初始保密意见-{tag}：该原文按保密材料管理。"},
        ],
    })
    recipient = service.register_recipient({
        "name": f"外部接收方-{tag}-启明律所",
        "organization": "启明律师事务所",
        "contact": f"contact-{tag}@example.com",
        "permission": "external",
    })
    issuance = service.issue_package({
        "package_id": package["package_id"],
        "recipient_id": recipient["recipient_id"],
        "issued_by": "合规签发员",
    })
    return {
        "tag": tag,
        "basis": basis,
        "package": package,
        "package_id": package["package_id"],
        "recipient": recipient,
        "recipient_id": recipient["recipient_id"],
        "issuance": issuance["issuance"],
        "issuance_id": issuance["issuance_id"],
    }


def assert_no_marker(text: str, context: str) -> None:
    assert MARKER not in text, f"保密短语泄漏到{context}: {text[:300]!r}"


@pytest.fixture(autouse=True)
def _reset_singleton():
    singleton.reset()
    yield
    singleton.reset()


@pytest.fixture()
def client():
    # TestClient 依赖 httpx；缺失时仅跳过两个 HTTP 面测试，服务层用例照常运行。
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------------
# 1. 服务层：内外报告分离与结论回查
# ---------------------------------------------------------------------------

def test_internal_contains_secret_but_external_does_not(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "s11.sqlite3"))
    ctx = build_scenario(svc)
    pkg = ctx["package_id"]

    internal = svc.get_internal_report(pkg)
    external = svc.get_external_report(pkg)

    # 内部版本能看到保密原文（内部审计需要）。
    assert MARKER in json.dumps(internal, ensure_ascii=False)
    assert internal["attachment"]["contains_secret_marker"] is True

    # 对外版本不含保密短语、不含未获准摘要、不含保密意见。
    ext_text = json.dumps(external, ensure_ascii=False)
    assert_no_marker(ext_text, "对外报告")
    assert f"未获准摘要-{ctx['tag']}" not in ext_text
    assert "初始保密意见" not in ext_text
    ext_summary_ids = {s["summary_id"] for s in external["summaries"]}
    ext_conc_ids = {c["conclusion_id"] for c in external["conclusions"]}
    assert ext_summary_ids == {f"SUM-{ctx['tag']}-1"}
    assert ext_conc_ids == {f"CONC-{ctx['tag']}-1", f"CONC-{ctx['tag']}-2"}
    # 对外报告保留获准摘要正文与可引用结论正文。
    assert f"获准摘要-{ctx['tag']}" in ext_text
    assert f"可引用结论-{ctx['tag']}-1" in ext_text


def test_conclusion_number_traces_to_review_basis(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "trace.sqlite3"))
    ctx = build_scenario(svc)
    trace = svc.trace_conclusion(ctx["package_id"], f"CONC-{ctx['tag']}-1")
    assert trace["basis"]["traceable"] is True
    assert trace["basis"]["source"] == "review"
    assert trace["basis"]["ref"] == ctx["basis"]["review_no"]
    # 用结论编号在人工复核找到的原依据中包含保密原文。
    assert MARKER in trace["basis"]["excerpt"]
    assert trace["basis"]["record"]["复核编号"] == ctx["basis"]["review_no"]


def test_recipient_scope_is_frozen_and_minimal(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "scope.sqlite3"))
    ctx = build_scenario(svc)

    # 默认签发范围 = 全部获准项；未获准摘要与保密附件不在范围内。
    scope = ctx["issuance"]["scope"]
    assert scope["summary_ids"] == [f"SUM-{ctx['tag']}-1"]
    assert set(scope["conclusion_ids"]) == {f"CONC-{ctx['tag']}-1", f"CONC-{ctx['tag']}-2"}
    assert scope["includes_confidential_attachment"] is False
    assert all(MARKER not in json.dumps(item, ensure_ascii=False) for item in scope["items"])

    # 显式越权请求未获准摘要 -> 拒绝，且回执安全。
    with pytest.raises(Exception) as excinfo:
        svc.issue_package({
            "package_id": ctx["package_id"],
            "recipient_id": ctx["recipient_id"],
            "summary_ids": [f"SUM-{ctx['tag']}-2"],
        })
    err = excinfo.value
    assert err.code == "SCOPE_NOT_APPROVED"
    assert_no_marker(json.dumps(err.envelope(), ensure_ascii=False), "越权签发回执")

    # 不同接收方可以拿到不同的、各自获准的子范围。
    other = svc.register_recipient({"name": f"第二接收方-{ctx['tag']}"})
    iss2 = svc.issue_package({
        "package_id": ctx["package_id"],
        "recipient_id": other["recipient_id"],
        "conclusion_ids": [f"CONC-{ctx['tag']}-2"],
    })
    claim = svc.create_claim({"issuance_id": iss2["issuance_id"]})
    assert claim["ok"] is True
    delivered_ids = {c["conclusion_id"] for c in claim["package"]["conclusions"]}
    assert delivered_ids == {f"CONC-{ctx['tag']}-2"}
    assert claim["package"]["summaries"] == []


# ---------------------------------------------------------------------------
# 2. 领取交付、凭据步骤、失败回执与回收拦截
# ---------------------------------------------------------------------------

def test_successful_claim_records_credential_step_and_attribution(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "claim.sqlite3"))
    ctx = build_scenario(svc)
    result = svc.create_claim({"issuance_id": ctx["issuance_id"], "viewer": "王律师"})

    assert result["ok"] is True
    assert result["code"] == "DELIVERED"
    # 规范的“合法交付凭据取得步骤”。
    assert result["credential_step"] == "credential_issued"
    claim = result["claim"]
    steps = [t["step"] for t in claim["step_trail"]]
    assert steps == ["requested", "authorized", "credential", "assembled", "delivered"]
    assert claim["credential"]["obtained_step_label"] == "交付凭据取得"

    # 外发 JSON 与 Markdown 均无保密短语。
    assert_no_marker(json.dumps(result["package"], ensure_ascii=False), "领取外发包")
    md = svc.render_external_markdown(result["package"])
    assert_no_marker(md, "Markdown 外发文件")
    assert f"CONC-{ctx['tag']}-1" in md

    # 阅览归属随签发可追溯：签发记录上有交付归属。
    fresh_iss = svc.get_issuance(ctx["issuance_id"])
    assert fresh_iss["delivery_count"] == 1
    attr = fresh_iss["deliveries"][0]
    assert attr["viewer"] == "王律师"
    assert attr["recipient_id"] == ctx["recipient_id"]
    assert attr["credential_step"] == "credential_issued"

    # 证据包能回查实际引用了什么。
    evidence = svc.get_issuance_evidence(ctx["issuance_id"])
    cited = {c["id"]: c.get("basis", {}).get("source") for c in evidence["used_citations"]}
    assert cited[f"CONC-{ctx['tag']}-1"] == "review"
    assert cited[f"CONC-{ctx['tag']}-2"] == "review"


def test_revocation_blocks_reclaim_and_failure_receipt_is_traceable_and_safe(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "revoke.sqlite3"))
    ctx = build_scenario(svc)
    # 先正常领取一次。
    first = svc.create_claim({"issuance_id": ctx["issuance_id"]})
    assert first["ok"] is True

    # 人工复核回收接收权限。
    rv = svc.revoke_recipient(ctx["recipient_id"], reason="保密权限复核不通过", operator="合规复核")
    assert ctx["issuance_id"] in rv["affected_issuances"]

    # 回收生效后重新领取 -> 拦截。
    denied = svc.create_claim({"issuance_id": ctx["issuance_id"]})
    assert denied["ok"] is False
    assert denied["code"] == "RECIPIENT_REVOKED"
    receipt = denied["receipt"]
    # 失败可回查外发范围。
    scope = receipt["outbound_scope"]
    assert scope["issuance_id"] == ctx["issuance_id"]
    assert scope["package_id"] == ctx["package_id"]
    assert scope["recipient_id"] == ctx["recipient_id"]
    assert set(scope["conclusion_ids"]) == {f"CONC-{ctx['tag']}-1", f"CONC-{ctx['tag']}-2"}
    assert scope["scope_hash"] == ctx["issuance"]["scope_hash"]
    # 失败回执/错误响应不含保密短语。
    assert_no_marker(json.dumps(denied, ensure_ascii=False), "回收失败回执")

    # 失败领取单与回执均已台账化。
    claims = svc.list_claims(issuance_id=ctx["issuance_id"])
    failed = [c for c in claims if c["status"] == "failed"]
    assert len(failed) == 1
    assert failed[0]["receipt"]["receipt_id"] == receipt["receipt_id"]
    receipts = svc.list_receipts()
    assert any(r["receipt_id"] == receipt["receipt_id"] for r in receipts)

    # 对失败领取单取文件 -> 安全回执而非密文。
    with pytest.raises(Exception) as excinfo:
        svc.claim_file(failed[0]["claim_id"])
    assert excinfo.value.code == "CLAIM_NOT_DELIVERED"
    assert_no_marker(json.dumps(excinfo.value.envelope(), ensure_ascii=False), "失败文件回执")


def test_unknown_references_return_safe_receipts(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "unknown.sqlite3"))
    ctx = build_scenario(svc)

    for call in [
        lambda: svc.create_claim({"issuance_id": "ISS-NOPE"}),
        lambda: svc.trace_conclusion(ctx["package_id"], "CONC-NOPE"),
        lambda: svc.get_issuance_evidence("ISS-NOPE"),
        lambda: svc.revoke_recipient("RCP-NOPE"),
    ]:
        with pytest.raises(ControlledError) as ei:
            call()
        assert ei.value.message and MARKER not in ei.value.message
        assert_no_marker(json.dumps(ei.value.envelope(), ensure_ascii=False), "异常回执")


# ---------------------------------------------------------------------------
# 3. 领取在途与回收冲突的竞态（确定性闸门）
# ---------------------------------------------------------------------------

def test_race_revoke_after_credential_records_lawful_credential_step(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "race1.sqlite3"))
    ctx = build_scenario(svc)
    opened = svc.create_claim({"issuance_id": ctx["issuance_id"]}, auto_run=False)
    cid = opened["claim"]["claim_id"]

    # 在“交付凭据取得”步骤之后、组装/交付之前布防。
    svc.gate.arm(cid, "after_credential")
    result_box: dict = {}

    def worker() -> None:
        result_box["result"] = svc.run_claim(cid)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert svc.gate.wait_reached(cid, "after_credential", timeout=10), "管线未到达凭据后闸门"

    mid = svc.get_claim(cid)
    assert mid["credential"] is not None
    assert mid["credential"]["credential_step"] == "credential_issued"
    cred_seq = mid["credential"]["event_seq"]

    # 领取请求尚未返回时收回资格。
    rv = svc.revoke_recipient(ctx["recipient_id"], reason="竞态：领取在途时回收", operator="复核员")
    rev_seq = rv["revocation_event_seq"]
    assert cred_seq < rev_seq  # 交付凭据的台账序号早于回收

    svc.gate.release(cid, "after_credential")
    thread.join(timeout=15)
    assert not thread.is_alive(), "领取线程超时未结束"

    result = result_box["result"]
    # 凭据在回收生效前已合法取得，在途交付按凭据完成，且冲突顺序被记录。
    assert result["ok"] is True
    assert result["race"]["ordering"] == "credential_before_revocation"
    assert result["race"]["lawful_delivery_basis_step"] == "credential"
    trail_steps = [t["step"] for t in result["claim"]["step_trail"]]
    assert "credential" in trail_steps and "delivered" in trail_steps
    assert_no_marker(json.dumps(result, ensure_ascii=False), "竞态在途交付包")

    # 回收生效后的新领取不能得到包。
    again = svc.create_claim({"issuance_id": ctx["issuance_id"]})
    assert again["ok"] is False and again["code"] == "RECIPIENT_REVOKED"
    assert_no_marker(json.dumps(again, ensure_ascii=False), "竞态后重新领取回执")

    # 证据台账包含完整顺序。
    evidence = svc.get_issuance_evidence(ctx["issuance_id"])
    seqs = [e["seq"] for e in evidence["ledger_events"]]
    assert cred_seq in seqs and rev_seq in seqs
    race_claim = next(c for c in evidence["claims"] if c["claim_id"] == cid)
    assert race_claim["race"]["ordering"] == "credential_before_revocation"


def test_race_revoke_before_authorization_intercepts_inflight_claim(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "race2.sqlite3"))
    ctx = build_scenario(svc)
    opened = svc.create_claim({"issuance_id": ctx["issuance_id"]}, auto_run=False)
    cid = opened["claim"]["claim_id"]

    svc.gate.arm(cid, "before_authorized")
    result_box: dict = {}

    def worker() -> None:
        result_box["result"] = svc.run_claim(cid)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert svc.gate.wait_reached(cid, "before_authorized", timeout=10)

    rv = svc.revoke_recipient(ctx["recipient_id"], reason="授权前回收")
    svc.gate.release(cid, "before_authorized")
    thread.join(timeout=15)
    assert not thread.is_alive()

    result = result_box["result"]
    assert result["ok"] is False
    assert result["code"] == "RECIPIENT_REVOKED"
    claim = svc.get_claim(cid)
    assert claim["status"] == "failed"
    assert claim["credential"] is None  # 未取得交付凭据
    assert claim["receipt"]["step"] == "authorized"
    assert claim["receipt"]["outbound_scope"]["issuance_id"] == ctx["issuance_id"]
    assert_no_marker(json.dumps(result, ensure_ascii=False), "授权前拦截回执")
    assert rv["revocation_event_seq"] is not None

    # 之后重新领取同样被拦截。
    again = svc.create_claim({"issuance_id": ctx["issuance_id"]})
    assert again["ok"] is False


# ---------------------------------------------------------------------------
# 4. 补录保密意见后的内外版本回查
# ---------------------------------------------------------------------------

def test_new_confidential_opinion_only_reaches_internal_version(tmp_path):
    svc = ControlledPackageService(db_path=str(tmp_path / "opinion.sqlite3"))
    ctx = build_scenario(svc)
    # 先签发并领取（冻结快照）。
    claim = svc.create_claim({"issuance_id": ctx["issuance_id"]})
    assert claim["ok"] is True
    frozen_hash = claim["artifact"]["content_hash"]
    external_before = svc.get_external_report(ctx["package_id"])
    ext_hash_before = external_before["content_hash"]

    # 内部法务提交这段原文的新保密意见。
    updated = svc.add_opinion(ctx["package_id"], {
        "author": "内部法务-李",
        "content": f"新保密意见：针对上述原文补充认定为最高保密等级，追踪编号 {OPINION_PHRASE}。",
    })
    assert updated["ok"] is True

    internal = svc.get_internal_report(ctx["package_id"])
    external_after = svc.get_external_report(ctx["package_id"])
    versions = svc.version_check(ctx["package_id"])

    # 内部版本升版且包含新意见。
    assert internal["version"] == 2
    assert OPINION_PHRASE in json.dumps(internal, ensure_ascii=False)
    assert versions["internal"]["version"] == 2
    assert versions["internal"]["opinion_count"] == 2

    # 对外版本仍是 v1、哈希不变、不含新意见内容，也不含 XY-SECRET。
    assert external_after["version"] == 1
    assert external_after["content_hash"] == ext_hash_before
    ext_text = json.dumps(external_after, ensure_ascii=False)
    assert OPINION_PHRASE not in ext_text
    assert_no_marker(ext_text, "补录意见后的对外版本")
    assert versions["external"]["contains_latest_opinion"] is False
    assert versions["opinion_isolation_verified"] is True

    # 既有签发/已交付包的范围与文件哈希不混入新意见。
    evidence = svc.get_issuance_evidence(ctx["issuance_id"])
    scope_text = json.dumps(evidence["outbound_scope"], ensure_ascii=False)
    assert OPINION_PHRASE not in scope_text
    delivered = svc.get_claim(claim["claim_id"])
    assert delivered["artifact"]["content_hash"] == frozen_hash
    file_text, _, _ = svc.claim_file(claim["claim_id"], fmt="json")
    assert OPINION_PHRASE not in file_text
    assert_no_marker(file_text, "补录意见后的已交付文件")


# ---------------------------------------------------------------------------
# 5. HTTP 端到端（TestClient）：所有响应面的保密隔离
# ---------------------------------------------------------------------------

def test_http_full_scenario_and_all_error_surfaces_are_clean(client):
    tag = unique_tag()
    basis = create_review_basis(tag)
    review_no = basis["review_no"]

    # 生成内外报告。
    resp = client.post("/api/controlled-packages", json={
        "report_no": f"REPO-HTTP-{tag}",
        "title": f"HTTP 场景报告-{tag}",
        "attachment": {"title": "保密附件", "content": f"保密原文含 {MARKER}，禁止外发。"},
        "summaries": [
            {"id": f"HS-{tag}-1", "text": f"HTTP获准摘要-{tag}", "approved": True},
            {"id": f"HS-{tag}-2", "text": f"HTTP未获准摘要-{tag}", "approved": False},
        ],
        "conclusions": [
            {"id": f"HC-{tag}-1", "text": f"HTTP可引用结论-{tag}-1", "basis_ref": review_no},
        ],
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    pid = body["package_id"]
    # 创建回执是内部管理通道（含内部聚合）；保密隔离的硬约束针对对外报告、
    # 外发文件与失败回执，下面逐一面校验。

    # 对外端点不含保密短语。
    ext = client.get(f"/api/controlled-packages/{pid}/external")
    assert ext.status_code == 200
    assert_no_marker(ext.text, "HTTP 对外报告响应")
    assert f"HTTP获准摘要-{tag}" in ext.text
    assert f"HC-{tag}-1" in ext.text
    assert f"HTTP未获准摘要-{tag}" not in ext.text

    internal = client.get(f"/api/controlled-packages/{pid}/internal")
    assert MARKER in internal.text  # 内部通道保留原依据

    trace = client.get(f"/api/controlled-packages/{pid}/trace/HC-{tag}-1")
    assert trace.status_code == 200 and trace.json()["basis"]["source"] == "review"
    assert MARKER in trace.text  # 内部追溯回查

    # 接收方 + 签发 + 领取。
    rcp = client.post("/api/controlled-recipients", json={
        "name": f"HTTP接收方-{tag}", "contact": "x@example.com"})
    rid = rcp.json()["recipient_id"]
    iss = client.post("/api/controlled-issuances", json={
        "package_id": pid, "recipient_id": rid})
    iid = iss.json()["issuance_id"]
    claim = client.post("/api/controlled-claims", json={"issuance_id": iid, "viewer": "HTTP阅览人"})
    assert claim.status_code == 200 and claim.json()["ok"] is True
    cid = claim.json()["claim_id"]
    assert_no_marker(claim.text, "HTTP 领取响应")

    pkg_resp = client.get(f"/api/controlled-claims/{cid}/package")
    assert_no_marker(pkg_resp.text, "HTTP 领取包查询")
    file_resp = client.get(f"/api/controlled-claims/{cid}/file?format=md")
    assert file_resp.status_code == 200
    assert "attachment" in file_resp.headers.get("content-disposition", "")
    assert_no_marker(file_resp.text, "HTTP 外发 Markdown 文件")

    # 回收 + 重新领取。
    rev = client.post(f"/api/controlled-recipients/{rid}/revoke", json={"reason": "HTTP 复核回收"})
    assert rev.json()["ok"] is True
    denied = client.post("/api/controlled-claims", json={"issuance_id": iid})
    assert denied.status_code == 200
    denied_body = denied.json()
    assert denied_body["ok"] is False and denied_body["code"] == "RECIPIENT_REVOKED"
    assert_no_marker(denied.text, "HTTP 回收后领取错误响应")
    assert denied_body["receipt"]["outbound_scope"]["issuance_id"] == iid

    denied_file = client.get(f"/api/controlled-claims/{denied_body['claim']['claim_id']}/file")
    assert_no_marker(denied_file.text, "HTTP 失败文件端点")

    # 其他错误面：未知资源/越权范围。
    for url, payload in [
        ("/api/controlled-claims", {"issuance_id": "ISS-GHOST"}),
        ("/api/controlled-issuances", {"package_id": pid, "recipient_id": "RCP-GHOST"}),
    ]:
        r = client.post(url, json=payload)
        assert_no_marker(r.text, f"错误响应 {url}")
        assert r.json()["ok"] is False

    bad_trace = client.get(f"/api/controlled-packages/{pid}/trace/NOPE")
    assert_no_marker(bad_trace.text, "未知结论错误响应")
    assert bad_trace.json()["code"] == "CONCLUSION_NOT_FOUND"

    # 补录意见后回查版本。
    op = client.post(f"/api/controlled-packages/{pid}/opinions",
                     json={"author": "法务", "content": f"新意见 {OPINION_PHRASE}-HTTP"})
    assert op.json()["ok"] is True
    versions = client.get(f"/api/controlled-packages/{pid}/versions").json()
    assert versions["internal"]["version"] == 2
    assert versions["external"]["contains_latest_opinion"] is False
    ext2 = client.get(f"/api/controlled-packages/{pid}/external")
    assert OPINION_PHRASE not in ext2.text
    assert_no_marker(ext2.text, "HTTP 补录意见后的对外版本")

    # 回执列表与证据均可回查。
    receipts = client.get("/api/controlled-receipts")
    assert receipts.json()["total"] >= 1
    assert_no_marker(receipts.text, "回执列表")
    evidence = client.get(f"/api/controlled-issuances/{iid}/evidence")
    assert evidence.status_code == 200
    assert any(c["id"] == f"HC-{tag}-1" for c in evidence.json()["used_citations"])


def test_http_gate_endpoints_arm_and_release(client):
    tag = unique_tag()
    ctx = build_scenario(singleton, tag)
    opened = client.post("/api/controlled-claims",
                         json={"issuance_id": ctx["issuance_id"], "stage": "begin"}).json()
    cid = opened["claim"]["claim_id"]
    arm = client.post("/api/controlled-gate/arm", json={"claim_id": cid, "point": "after_credential"})
    assert arm.json()["ok"] is True
    status = client.get("/api/controlled-gate/status").json()
    assert any(g["claim_id"] == cid and g["point"] == "after_credential" for g in status["gates"])
    rel = client.post("/api/controlled-gate/release",
                      json={"claim_id": cid, "point": "after_credential"})
    assert rel.json()["ok"] is True


# ---------------------------------------------------------------------------
# 6. 与既有模块/通用动作通道的兼容性
# ---------------------------------------------------------------------------

def test_existing_modules_and_registry_intact():
    from app.store import store
    assert len(store.module_names()) >= 18
    assert SERVICES["controlled_package"] is singleton
    # 既有通用测试依赖的服务仍在首位且可用。
    contract = list(SERVICES.values())[0]
    entry, missing = contract.create_entry(
        dict(zip(contract.LIST_FIELDS, contract.LIST_FIELDS))
    )
    assert entry is not None and entry["status"] == contract.STATUS_ORDER[0]


def test_report_action_channel_dispatches_controlled_workflow():
    # 通用动作通道 /api/report/{id}/actions 背后的 ReportService 也能驱动
    # 受控工作流；它委托给进程内单例台账，因此场景建在 singleton 上。
    ctx = build_scenario(singleton)
    report_svc = SERVICES["report"]
    result, message = report_svc.run_action(
        1, "补录保密意见",
        {"package_id": ctx["package_id"], "content": f"经通用动作通道补录 {OPINION_PHRASE}-ACT"},
    )
    assert result is not None
    assert result["ok"] is True
    assert "已补录" in message or "保密意见" in message
    check = singleton.version_check(ctx["package_id"])
    assert check["internal"]["opinion_count"] == 2  # 初始 1 + 补录 1
    assert check["external"]["contains_latest_opinion"] is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
