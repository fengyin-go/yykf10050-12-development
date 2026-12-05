"""受控报告包领域服务。

业务主线（与验收场景一一对应）::

    保密附件(含 XY-SECRET)
        └─> 生成内外两份报告（内部含依据引用；外部只含获准摘要+可引用结论）
            └─> 登记外部接收方（保密权限/资格）
                └─> 签发受控报告包（冻结该接收方的分范围快照 + 签发凭据）
                    └─> 外部领取（分步管线：受理→权限核验→交付凭据→组装→交付）
                        └─> 回收接收权限（立即生效；在途领取按凭据取得步骤留痕）
                            └─> 回收后重新领取被拦截，失败回执可回查外发范围
    内部法务补录新保密意见 → 只升内部版本；外部快照与既有签发范围保持不变。

所有对外投影在返回前经过 :mod:`app.services.controlled_security` 扫描，
保密短语不会出现在外发文件或任何失败回执/错误消息中。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from app.services.base import BaseModuleService
from app.services.controlled_security import (
    SECRET_MARKER,
    ControlledError,
    assert_external_clean,
    find_phrases,
    normalize_phrases,
    scan_value,
)
from app.services.controlled_store import ControlledRepository, now_iso
from app.store import store

#: 领取管线的标准步骤（code -> 中文标签）。交付凭据在 ``credential`` 步骤取得。
PIPELINE_STEPS: list[tuple[str, str]] = [
    ("requested", "领取请求受理"),
    ("authorized", "权限核验"),
    ("credential", "交付凭据取得"),
    ("assembled", "外发包组装"),
    ("delivered", "交付完成"),
]
STEP_LABELS = dict(PIPELINE_STEPS)
#: 台账中用来标明“合法交付凭据取得步骤”的规范值。
CREDENTIAL_STEP_CODE = "credential_issued"

SAFE_ERROR_MESSAGES: dict[str, str] = {
    "INVALID_PAYLOAD": "请求内容不完整或格式不正确",
    "PACKAGE_NOT_FOUND": "受控报告包不存在或已归档",
    "ATTACHMENT_NOT_FOUND": "保密附件不存在",
    "CONCLUSION_NOT_FOUND": "结论编号在该报告包中不存在",
    "RECIPIENT_NOT_FOUND": "外部接收方不存在或未登记",
    "RECIPIENT_REVOKED": "接收权限已回收，领取请求被拦截",
    "ISSUANCE_NOT_FOUND": "受控签发记录不存在",
    "ISSUANCE_REVOKED": "该受控报告包签发已回收，领取请求被拦截",
    "SCOPE_NOT_APPROVED": "请求共享的内容超出获准范围，签发被拒绝",
    "SCOPE_EMPTY": "签发范围为空，没有可共享的获准说明",
    "CLAIM_NOT_FOUND": "领取单不存在",
    "CLAIM_NOT_DELIVERED": "领取单尚未完成合法交付，没有外发文件",
    "SECRET_GUARD_BLOCKED": "外发内容未通过保密校验，交付已中止",
    "GATE_NOT_ARMED": "并发复核闸门未在该步骤布防",
}


def safe_message(code: str) -> str:
    return SAFE_ERROR_MESSAGES.get(code, "受控报告包处理失败")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def pick(values: dict[str, Any], *keys: str, default: Any = None) -> Any:
    """按候选键名取第一个“非空”值（兼容中英文契约）。"""
    for key in keys:
        if key in values and values[key] is not None and str(values[key]).strip() != "":
            return values[key]
    return default


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return [value]


def as_id_list(value: Any) -> list[str] | None:
    """把 id 列表归一化；None 表示“调用方未显式指定范围”。"""
    if value is None:
        return None
    return [str(item).strip() for item in as_list(value) if str(item).strip()]


def canonical_hash(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {
            "true", "1", "yes", "y", "on", "approved", "shared", "external",
            "是", "已获准", "获准", "已批准", "批准", "可共享", "共享", "允许",
        }
    return False


class PipelineGate:
    """领取管线的确定性并发闸门（也作为人工复核暂停点）。

    测试/复核方可在某个步骤边界 ``arm`` 一个闸门；管线执行到该边界时会
    等待 ``release``，从而可以在“领取请求尚未返回”时插入权限回收。
    未布防的边界完全不阻塞。
    """

    POINTS = [
        "requested",
        "before_authorized",
        "after_authorized",
        "after_credential",
        "after_assembled",
        "before_delivered",
    ]

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._gates: dict[tuple[str, str], tuple[threading.Event, threading.Event]] = {}

    def _key(self, claim_id: str, point: str) -> tuple[str, str]:
        return (str(claim_id), point)

    def arm(self, claim_id: str, point: str) -> dict[str, Any]:
        if point not in self.POINTS:
            raise ControlledError("INVALID_PAYLOAD", f"未知管线暂停点：{point}")
        reached = threading.Event()
        release = threading.Event()
        with self._guard:
            self._gates[self._key(claim_id, point)] = (reached, release)
        return {"armed": True, "claim_id": claim_id, "point": point}

    def wait_reached(self, claim_id: str, point: str, timeout: float = 10.0) -> bool:
        with self._guard:
            gate = self._gates.get(self._key(claim_id, point))
        if gate is None:
            return False
        return gate[0].wait(timeout)

    def release(self, claim_id: str, point: str) -> dict[str, Any]:
        with self._guard:
            gate = self._gates.get(self._key(claim_id, point))
        if gate is None:
            raise ControlledError("GATE_NOT_ARMED", safe_message("GATE_NOT_ARMED"))
        gate[1].set()
        return {"released": True, "claim_id": claim_id, "point": point}

    def point(self, claim_id: str, point: str, timeout: float = 30.0) -> None:
        """管线边界调用：若已布防则报告到达并等待放行。"""
        with self._guard:
            gate = self._gates.get(self._key(claim_id, point))
        if gate is None:
            return
        reached, release = gate
        reached.set()
        release.wait(timeout)

    def status(self) -> list[dict[str, Any]]:
        with self._guard:
            return [
                {"claim_id": cid, "point": point, "reached": reached.is_set(),
                 "released": released.is_set()}
                for (cid, point), (reached, released) in self._gates.items()
            ]

    def reset(self) -> None:
        with self._guard:
            self._gates.clear()


class ControlledPackageService(BaseModuleService):
    """受控报告包领域服务；同时以 ``controlled_package`` 模块注册进资源表。"""

    MODULE = "controlled_package"
    ENTITY = "受控报告包"
    LIST_FIELDS = ["package_no", "report_no", "title"]
    REQUIRED_FIELDS = ["title"]
    STATUS_ORDER = ["草稿", "已签发", "已回收"]
    ACTION_RULES: dict[str, str] = {}
    NEGATIVE_ACTIONS: list[str] = []

    #: 供通用动作通道（/api/report/{id}/actions 等）分派的工作流动作。
    WORKFLOW_ACTIONS: dict[str, str] = {
        "生成受控报告包": "create_package",
        "新建受控报告包": "create_package",
        "签发受控报告包": "issue_package",
        "受控签发": "issue_package",
        "签发受控包": "issue_package",
        "外部领取": "create_claim",
        "受控领取": "create_claim",
        "领取受控包": "create_claim",
        "发起领取": "create_claim",
        "回收接收权限": "revoke_recipient",
        "回收权限": "revoke_recipient",
        "回收签发": "revoke_issuance",
        "回收受控包": "revoke_issuance",
        "补录保密意见": "add_opinion",
        "新增保密意见": "add_opinion",
        "补充保密意见": "add_opinion",
        "回查内外版本": "version_check",
        "回查签发证据": "get_issuance_evidence",
    }

    def __init__(self, db_path: str | None = None) -> None:
        self.repo = ControlledRepository(db_path)
        self.gate = PipelineGate()
        #: 额外的管线钩子 (point, context) -> None，主要用于脚本化竞态测试。
        self.hooks: list[Callable[[str, dict[str, Any]], None]] = []

    # ------------------------------------------------------------------
    # 基础设施
    # ------------------------------------------------------------------

    def reset(self) -> None:
        """清空受控子系统全部数据与闸门（测试隔离用）。"""
        self.repo.reset()
        self.gate.reset()
        self.hooks.clear()

    def _event(
        self,
        aggregate: str,
        event_type: str,
        *,
        step: str = "",
        data: dict[str, Any] | None = None,
    ) -> int:
        return self.repo.event(aggregate, event_type, step=step, data=data or {})

    def _hook(self, point: str, context: dict[str, Any]) -> None:
        for hook in list(self.hooks):
            hook(point, context)

    def _next_report_no(self) -> str:
        count = len(self.repo.list("packages")) + 1
        return f"REPO-CTRL-{count:04d}"

    def _receipt(
        self,
        code: str,
        *,
        step: str = "",
        claim: dict[str, Any] | None = None,
        issuance: dict[str, Any] | None = None,
        package: dict[str, Any] | None = None,
        recipient_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        scope: dict[str, Any] | None = None
        iss = issuance
        if iss is None and claim is not None:
            iss = self.repo.get("issuances", claim.get("issuance_id", ""))
        pkg = package
        if pkg is None and iss is not None:
            pkg = self.repo.get("packages", iss.get("package_id", ""))
        if iss is not None:
            scope_obj = iss.get("scope") or {}
            scope = {
                "package_id": iss.get("package_id"),
                "package_no": (pkg or {}).get("package_no") or iss.get("package_no"),
                "report_no": (pkg or {}).get("report_no") or iss.get("report_no"),
                "issuance_id": iss.get("issuance_id"),
                "issuance_no": iss.get("issuance_no") or iss.get("issuance_id"),
                "recipient_id": iss.get("recipient_id") or recipient_id,
                "summary_ids": list(scope_obj.get("summary_ids") or []),
                "conclusion_ids": list(scope_obj.get("conclusion_ids") or []),
                "scope_hash": iss.get("scope_hash"),
            }
        elif pkg is not None:
            ext = pkg.get("external_report") or {}
            scope = {
                "package_id": pkg.get("package_id"),
                "package_no": pkg.get("package_no"),
                "report_no": pkg.get("report_no"),
                "summary_ids": [s.get("summary_id") for s in ext.get("summaries", [])],
                "conclusion_ids": [c.get("conclusion_id") for c in ext.get("conclusions", [])],
            }
        receipt = {
            "receipt_id": new_id("RCPT"),
            "at": now_iso(),
            "code": code,
            "message": safe_message(code),
            "step": step,
            "claim_id": (claim or {}).get("claim_id"),
            "recipient_id": recipient_id or (iss or {}).get("recipient_id"),
            "outbound_scope": scope,
        }
        if extra:
            receipt.update(extra)
        return receipt

    # ------------------------------------------------------------------
    # 通用资源通道兼容（/api/controlled_package 与 SERVICES 注册表）
    # ------------------------------------------------------------------

    def list_entries(
        self,
        *,
        filters: dict[str, str] | None = None,
        keyword: str | None = None,
        status: str | None = None,
        page: int = 1,
        size: int = 20,
    ) -> tuple[list[dict[str, Any]], int]:
        return self.list_packages(keyword=keyword, page=page, size=size)

    def get_entry(self, entry_id: int | str) -> dict[str, Any] | None:
        pkg = self.repo.get("packages", str(entry_id))
        return self._package_summary(pkg) if pkg else None

    def create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        try:
            return self.create_package(values), []
        except ControlledError as exc:
            return None, [exc.message]

    # ------------------------------------------------------------------
    # 保密附件与内外报告生成
    # ------------------------------------------------------------------

    def _build_attachment(self, values: dict[str, Any], package_id: str) -> dict[str, Any]:
        content = pick(
            values, "content", "内容", "原文", "保密原文", "附件内容", "text", "secret_content",
            default="",
        )
        title = pick(values, "title", "标题", "附件名称", "name", default="保密附件")
        phrases = normalize_phrases(
            pick(values, "secret_phrases", "保密短语", "phrases", default=[SECRET_MARKER])
        )
        hits = find_phrases(content if isinstance(content, str) else str(content), phrases)
        attachment_id = pick(values, "attachment_id", "附件编号", "id", default=new_id("ATT"))
        return {
            "attachment_id": str(attachment_id),
            "附件编号": str(attachment_id),
            "package_id": package_id,
            "title": str(title),
            "标题": str(title),
            "classification": str(pick(values, "classification", "密级", "分类", "保密级别", default="保密")),
            "密级": "保密",
            "content": content,
            "原文": content,
            "secret_phrases": phrases,
            "marker_hits": hits,
            "contains_secret_marker": SECRET_MARKER in hits,
            "created_at": now_iso(),
        }

    def _build_summary(self, index: int, item: Any) -> dict[str, Any]:
        if isinstance(item, str):
            return {
                "summary_id": f"SUM-{index:03d}",
                "摘要编号": f"SUM-{index:03d}",
                "text": item,
                "摘要": item,
                "approved": True,
                "获准共享": True,
            }
        text = pick(item, "text", "内容", "摘要", "summary", "风险摘要", default="")
        approved = truthy_flag(
            pick(item, "approved", "shareable", "external", "获准", "获准共享", "已获准", "可共享",
                 "shared", "approval", default=False)
        )
        # 显式 status 也可能表达获准状态。
        status = str(item.get("status") or item.get("状态") or "")
        if status in {"已获准", "已批准", "approved", "approved_for_external", "可共享"}:
            approved = True
        sid = str(pick(item, "id", "summary_id", "摘要编号", default=f"SUM-{index:03d}"))
        return {
            "summary_id": sid,
            "摘要编号": sid,
            "text": str(text),
            "摘要": str(text),
            "approved": approved,
            "获准共享": approved,
            "approval_note": pick(item, "approval_note", "获准说明", default=""),
        }

    def _build_conclusion(self, index: int, item: Any) -> dict[str, Any]:
        if isinstance(item, str):
            cid = f"CONC-{index:03d}"
            return {
                "conclusion_id": cid,
                "结论编号": cid,
                "text": item,
                "结论": item,
                "citable": True,
                "可引用": True,
                "basis_ref": None,
                "basis_type": "manual",
                "basis_quote": "",
                "citation": {"conclusion_id": cid, "basis_type": "manual", "basis_ref": None},
            }
        cid = str(pick(item, "id", "conclusion_id", "结论编号", "code", default=f"CONC-{index:03d}"))
        text = str(pick(item, "text", "结论", "内容", "conclusion", "可引用结论", default=""))
        # 结论默认可引用；只有显式声明不可引用时才排除出对外结论集。
        citable = True
        if "citable" in item:
            citable = truthy_flag(item["citable"])
        if "可引用" in item:
            citable = truthy_flag(item["可引用"])
        if truthy_flag(pick(item, "not_citable", "不可引用", "confidential_only", default=False)):
            citable = False
        basis_ref = pick(
            item, "basis_ref", "依据编号", "复核编号", "引用编号", "source_ref", "review_no", "basis",
            "原依据编号", default=None,
        )
        basis_type = str(pick(item, "basis_type", "依据类型", "source_type", default="") or "")
        if not basis_type:
            ref_text = str(basis_ref or "")
            if ref_text.upper().startswith("REVI") or "复核" in ref_text:
                basis_type = "review"
            elif ref_text.upper().startswith("RISK"):
                basis_type = "risk_result"
            elif ref_text.upper().startswith("CLAU"):
                basis_type = "clause"
            elif ref_text.upper().startswith("STAT"):
                basis_type = "statute"
            elif ref_text.upper().startswith("ATT"):
                basis_type = "attachment"
            else:
                basis_type = "review" if basis_ref else "manual"
        basis_quote = str(pick(item, "basis_quote", "依据原文", "原依据摘录", "quote", default="") or "")
        citation = {
            "conclusion_id": cid,
            "conclusion_text": text,
            "basis_type": basis_type,
            "basis_ref": str(basis_ref) if basis_ref is not None else None,
            "basis_quote": basis_quote,
        }
        return {
            "conclusion_id": cid,
            "结论编号": cid,
            "text": text,
            "结论": text,
            "citable": citable,
            "可引用": citable,
            "basis_ref": citation["basis_ref"],
            "basis_type": basis_type,
            "basis_quote": basis_quote,
            "citation": citation,
        }

    def _build_opinion(self, index: int, item: Any) -> dict[str, Any]:
        if isinstance(item, str):
            content, author, opinion_id, at = item, "内部法务", f"OPN-{index:03d}", now_iso()
        else:
            content = str(pick(item, "content", "意见", "保密意见", "text", "opinion", default=""))
            author = str(pick(item, "author", "提交人", "法务", "作者", "legal", default="内部法务"))
            opinion_id = str(pick(item, "id", "opinion_id", "意见编号", default=f"OPN-{index:03d}"))
            at = str(pick(item, "created_at", "提交时间", "at", default=now_iso()))
        return {
            "opinion_id": opinion_id,
            "意见编号": opinion_id,
            "kind": "confidential_opinion",
            "类型": "保密意见",
            "author": author,
            "提交人": author,
            "content": content,
            "保密意见": content,
            "created_at": at,
        }

    def _build_external_report(self, package: dict[str, Any]) -> dict[str, Any]:
        """从内部材料冻结对外报告：只保留获准摘要与可引用结论。

        保密意见、附件原文、依据引用映射一律不进入对外报告；
        任何携带保密短语的条目都会被剔除并登记拦截记录。
        """
        phrases = normalize_phrases(
            (package.get("attachment") or {}).get("secret_phrases") or [SECRET_MARKER]
        )
        blocked: list[dict[str, str]] = []
        ext_summaries: list[dict[str, Any]] = []
        for summary in package["summaries"]:
            if not summary.get("approved"):
                continue
            if find_phrases(summary.get("text", ""), phrases):
                blocked.append({"kind": "summary", "id": summary["summary_id"], "reason": "secret_phrase"})
                continue
            ext_summaries.append(
                {"summary_id": summary["summary_id"], "摘要编号": summary["summary_id"],
                 "text": summary["text"], "摘要": summary["text"]}
            )
        ext_conclusions: list[dict[str, Any]] = []
        for conclusion in package["conclusions"]:
            if not conclusion.get("citable", True):
                continue
            if find_phrases(conclusion.get("text", ""), phrases):
                blocked.append({"kind": "conclusion", "id": conclusion["conclusion_id"],
                                "reason": "secret_phrase"})
                continue
            ext_conclusions.append(
                {"conclusion_id": conclusion["conclusion_id"], "结论编号": conclusion["conclusion_id"],
                 "text": conclusion["text"], "结论": conclusion["text"], "citable": True,
                 "可引用": True}
            )
        external = {
            "scope": "external",
            "scope_label": "对外报告",
            "version": 1,
            "package_id": package["package_id"],
            "report_no": package["report_no"],
            "报告编号": package["report_no"],
            "title": package["title"],
            "标题": package["title"],
            "generated_at": now_iso(),
            "summaries": ext_summaries,
            "摘要": [item["text"] for item in ext_summaries],
            "conclusions": ext_conclusions,
            "结论": [item["text"] for item in ext_conclusions],
            # 对外版本永不携带保密意见。
            "opinions": [],
            "保密意见": [],
            "share_notice": "本报告仅包含已获准共享的摘要与可引用结论；结论编号可供内部复核回查原依据。",
        }
        external["content_hash"] = canonical_hash(
            {"summaries": ext_summaries, "conclusions": ext_conclusions}
        )
        # 出厂强校验：对外对象整体不得含保密短语（含键名）。
        assert_external_clean(external, phrases)
        package["external_blocked_items"] = blocked
        return external

    def create_package(self, values: dict[str, Any]) -> dict[str, Any]:
        values = values or {}
        title = str(pick(values, "title", "标题", "报告标题", "名称", default="受控风险报告包"))
        report_no = str(pick(values, "report_no", "报告编号", "报告号", default=self._next_report_no()))
        operator = str(pick(values, "operator", "issued_by", "created_by", "负责人", "签发人", "提交人",
                            "操作人", default="法务"))
        package_id = new_id("CPKG")

        # 保密附件：内联内容 / 嵌套 attachment / 已有 attachment_id 三种入口。
        attachment: dict[str, Any] | None = None
        att_values = values.get("attachment") or values.get("附件")
        if isinstance(att_values, str):
            att_values = {"title": "保密附件", "content": att_values}
        attachment_id = pick(values, "attachment_id", "附件id", "保密附件id")
        secret_content = pick(
            values, "secret_content", "保密原文", "原文", "保密内容", "附件内容", "confidential_content",
            "content",
        )
        if attachment_id:
            attachment = self.repo.get("attachments", str(attachment_id))
            if attachment is None:
                raise ControlledError("ATTACHMENT_NOT_FOUND", safe_message("ATTACHMENT_NOT_FOUND"))
        elif isinstance(att_values, dict):
            attachment = self._build_attachment(att_values, package_id)
        elif secret_content is not None:
            attachment = self._build_attachment(
                {"title": pick(values, "attachment_title", "附件标题", default="保密附件"),
                 "content": secret_content},
                package_id,
            )
        else:
            attachment = self._build_attachment({"title": "保密附件", "content": ""}, package_id)
        self.repo.put("attachments", attachment["attachment_id"], attachment)

        summaries = [
            self._build_summary(i, item)
            for i, item in enumerate(as_list(values.get("summaries") or values.get("摘要")
                                            or values.get("获准摘要")), start=1)
        ]
        conclusions = [
            self._build_conclusion(i, item)
            for i, item in enumerate(as_list(values.get("conclusions") or values.get("结论")
                                            or values.get("可引用结论")), start=1)
        ]
        opinions = [
            self._build_opinion(i, item)
            for i, item in enumerate(as_list(values.get("opinions") or values.get("保密意见")
                                            or values.get("legal_opinions")), start=1)
        ]
        citations = {c["conclusion_id"]: c["citation"] for c in conclusions}

        package: dict[str, Any] = {
            "package_id": package_id,
            "package_no": package_id,
            "报告包编号": package_id,
            "report_no": report_no,
            "报告编号": report_no,
            "title": title,
            "标题": title,
            "operator": operator,
            "负责人": operator,
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "status": "已生成",
            "scope_mode": "internal/external 分范围",
            "attachment_id": attachment["attachment_id"],
            "attachment": attachment,
            "summaries": summaries,
            "conclusions": conclusions,
            "opinions": opinions,
            "citations": citations,
            "internal_version": 1,
            "issuance_ids": [],
            "external_blocked_items": [],
        }
        external = self._build_external_report(package)
        package["external_report"] = external
        package["external_snapshot"] = external
        self.repo.put("packages", package_id, package)
        self._event(package_id, "package.created", step="created",
                    data={"report_no": report_no, "operator": operator,
                          "attachment_id": attachment["attachment_id"],
                          "secret_marker_present": attachment.get("contains_secret_marker", False)})
        self._event(package_id, "reports.generated", step="generated",
                    data={"internal_version": 1,
                          "external_hash": external["content_hash"],
                          "approved_summary_ids": [s["summary_id"] for s in external["summaries"]],
                          "external_conclusion_ids": [c["conclusion_id"] for c in external["conclusions"]],
                          "blocked_items": package["external_blocked_items"]})
        return package

    # ------------------------------------------------------------------
    # 查询 / 版本回查 / 依据追溯
    # ------------------------------------------------------------------

    def _get_package(self, package_id: str) -> dict[str, Any]:
        pkg = self.repo.get("packages", str(package_id))
        if pkg is None:
            raise ControlledError("PACKAGE_NOT_FOUND", safe_message("PACKAGE_NOT_FOUND"))
        return pkg

    def _package_summary(self, pkg: dict[str, Any]) -> dict[str, Any]:
        ext = pkg.get("external_report") or {}
        return {
            "package_id": pkg["package_id"],
            "package_no": pkg.get("package_no"),
            "报告包编号": pkg.get("报告包编号"),
            "report_no": pkg.get("report_no"),
            "报告编号": pkg.get("报告编号"),
            "title": pkg.get("title"),
            "标题": pkg.get("标题"),
            "status": pkg.get("status"),
            "created_at": pkg.get("created_at"),
            "internal_version": pkg.get("internal_version", 1),
            "external_version": (ext or {}).get("version", 1),
            "attachment_id": pkg.get("attachment_id"),
            "summary_count": len(pkg.get("summaries", [])),
            "approved_summary_count": len(ext.get("summaries", [])),
            "conclusion_count": len(pkg.get("conclusions", [])),
            "external_conclusion_count": len(ext.get("conclusions", [])),
            "opinion_count": len(pkg.get("opinions", [])),
            "issuance_count": len(pkg.get("issuance_ids", [])),
        }

    def list_packages(self, keyword: str | None = None, page: int = 1, size: int = 20) -> tuple[list[dict[str, Any]], int]:
        rows = [self._package_summary(pkg) for pkg in self.repo.list("packages")]
        if keyword:
            kw = keyword.casefold()
            rows = [
                row for row in rows
                if kw in str(row.get("package_no", "")).casefold()
                or kw in str(row.get("report_no", "")).casefold()
                or kw in str(row.get("title", "")).casefold()
            ]
        total = len(rows)
        start = (max(1, page) - 1) * size
        return rows[start:start + size], total

    def get_package(self, package_id: str) -> dict[str, Any]:
        return self._get_package(package_id)

    def get_internal_report(self, package_id: str) -> dict[str, Any]:
        """内部版本：含保密附件元数据/原文、全部结论与解析后的原依据。"""
        pkg = self._get_package(package_id)
        conclusions = []
        for conclusion in pkg.get("conclusions", []):
            item = dict(conclusion)
            item["basis"] = self.resolve_citation(pkg, conclusion["conclusion_id"])
            conclusions.append(item)
        attachment = pkg.get("attachment") or self.repo.get("attachments", pkg.get("attachment_id", ""))
        return {
            "scope": "internal",
            "scope_label": "内部报告",
            "package_id": pkg["package_id"],
            "package_no": pkg.get("package_no"),
            "report_no": pkg.get("report_no"),
            "报告编号": pkg.get("报告编号"),
            "title": pkg.get("title"),
            "标题": pkg.get("标题"),
            "version": pkg.get("internal_version", 1),
            "internal_version": pkg.get("internal_version", 1),
            "updated_at": pkg.get("updated_at"),
            "attachment": attachment,
            "summaries": pkg.get("summaries", []),
            "conclusions": conclusions,
            "citations": pkg.get("citations", {}),
            "opinions": pkg.get("opinions", []),
            "保密意见": pkg.get("opinions", []),
            "external_version": (pkg.get("external_report") or {}).get("version", 1),
            "external_content_hash": (pkg.get("external_report") or {}).get("content_hash"),
        }

    def get_external_report(self, package_id: str) -> dict[str, Any]:
        """对外版本：创建时冻结的获准投影，补录意见不会改变它。"""
        pkg = self._get_package(package_id)
        external = pkg.get("external_report") or self._build_external_report(pkg)
        # 每次读取再校验一次，确保任何存储路径都不会把密文带出去。
        assert_external_clean(external)
        return external

    def version_check(self, package_id: str) -> dict[str, Any]:
        pkg = self._get_package(package_id)
        ext = pkg.get("external_report") or {}
        opinions = pkg.get("opinions", [])
        latest = opinions[-1] if opinions else None
        latest_text = (latest or {}).get("content", "")
        return {
            "ok": True,
            "package_id": pkg["package_id"],
            "report_no": pkg.get("report_no"),
            "internal": {
                "scope": "internal",
                "version": pkg.get("internal_version", 1),
                "opinion_count": len(opinions),
                "latest_opinion_id": (latest or {}).get("opinion_id"),
                "latest_opinion_author": (latest or {}).get("author"),
                "latest_opinion_content": latest_text,
                "contains_latest_opinion": bool(latest_text),
            },
            "external": {
                "scope": "external",
                "version": ext.get("version", 1),
                "content_hash": ext.get("content_hash"),
                "summary_count": len(ext.get("summaries", [])),
                "conclusion_count": len(ext.get("conclusions", [])),
                "opinion_count": 0,
                "contains_latest_opinion": bool(latest_text and latest_text in json.dumps(ext, ensure_ascii=False)),
            },
            "opinion_isolation_verified": bool(
                latest_text and latest_text not in json.dumps(ext, ensure_ascii=False)
            ) if latest_text else True,
        }

    def resolve_citation(self, package: dict[str, Any], conclusion_id: str) -> dict[str, Any]:
        """用结论编号回查原依据：先查通用复核/评估/条款/法规模块，再查保密附件。"""
        citation = (package.get("citations") or {}).get(conclusion_id) or {}
        ref = citation.get("basis_ref")
        ref_text = str(ref) if ref is not None else ""

        module_targets = [
            ("review", "复核", "复核编号", ["复核意见", "最终结论", "原评估结果"]),
            ("risk_result", "风险评估", "评估编号", ["风险等级", "置信度值", "附注"]),
            ("clause", "条款抽取", "条款编号", ["条款内容", "条款分类"]),
            ("statute", "法规库", "法规编号", ["法规名称", "生效日期"]),
            ("train_data", "训练样本", "样本编号", ["条款原文", "标注结果"]),
        ]
        if ref_text:
            for module, label, id_field, text_fields in module_targets:
                try:
                    rows = store.rows(module)
                except Exception:
                    rows = []
                for row in rows:
                    if str(row.get(id_field, "")) == ref_text or str(row.get("id", "")) == ref_text:
                        excerpt = next((str(row.get(f, "")) for f in text_fields if row.get(f)), "")
                        return {
                            "source": module,
                            "source_label": label,
                            "module": module,
                            "id_field": id_field,
                            "ref": ref_text,
                            "record": row,
                            "excerpt": excerpt,
                            "traceable": True,
                        }
        attachment = package.get("attachment") or self.repo.get(
            "attachments", package.get("attachment_id", "")
        )
        if attachment and (not ref_text or ref_text == attachment.get("attachment_id")
                           or citation.get("basis_type") == "attachment"):
            return {
                "source": "attachment",
                "source_label": "保密附件",
                "module": "controlled_attachment",
                "ref": attachment.get("attachment_id"),
                "record": {k: v for k, v in attachment.items()},
                "excerpt": attachment.get("content", ""),
                "traceable": True,
            }
        if citation.get("basis_quote"):
            return {
                "source": "manual_quote",
                "source_label": "补录依据摘录",
                "ref": ref_text,
                "excerpt": citation["basis_quote"],
                "traceable": True,
            }
        return {
            "source": "unresolved",
            "source_label": "未解析到原依据",
            "ref": ref_text,
            "excerpt": "",
            "traceable": False,
        }

    def trace_conclusion(self, package_id: str, conclusion_id: str) -> dict[str, Any]:
        pkg = self._get_package(package_id)
        conclusion = next(
            (c for c in pkg.get("conclusions", []) if c.get("conclusion_id") == str(conclusion_id)),
            None,
        )
        if conclusion is None:
            raise ControlledError("CONCLUSION_NOT_FOUND", safe_message("CONCLUSION_NOT_FOUND"))
        return {
            "ok": True,
            "package_id": pkg["package_id"],
            "report_no": pkg.get("report_no"),
            "conclusion": conclusion,
            "citation": pkg.get("citations", {}).get(conclusion["conclusion_id"]),
            "basis": self.resolve_citation(pkg, conclusion["conclusion_id"]),
        }

    # ------------------------------------------------------------------
    # 保密意见补录（只影响内部版本）
    # ------------------------------------------------------------------

    def add_opinion(self, package_id: str, values: dict[str, Any] | str) -> dict[str, Any]:
        if isinstance(values, str):
            values = {"content": values}
        pkg = self._get_package(package_id)
        index = len(pkg.get("opinions", [])) + 1
        opinion = self._build_opinion(index, values or {})
        # 编号冲突时追加随机后缀，保证补录意见可唯一追溯。
        if any(o.get("opinion_id") == opinion["opinion_id"] for o in pkg["opinions"]):
            opinion["opinion_id"] = f"OPN-{index:03d}-{uuid.uuid4().hex[:6].upper()}"
            opinion["意见编号"] = opinion["opinion_id"]
        pkg["opinions"].append(opinion)
        pkg["internal_version"] = int(pkg.get("internal_version", 1)) + 1
        pkg["updated_at"] = now_iso()
        self.repo.put("packages", pkg["package_id"], pkg)
        self._event(pkg["package_id"], "opinion.added", step="internal_review",
                    data={"opinion_id": opinion["opinion_id"], "author": opinion["author"],
                          "internal_version": pkg["internal_version"],
                          "external_hash_unchanged": (pkg.get("external_report") or {}).get("content_hash")})
        return {
            "ok": True,
            "message": "保密意见已补录到内部报告；对外报告与既有签发范围保持不变",
            "opinion": opinion,
            "internal_report": self.get_internal_report(pkg["package_id"]),
            "external_report": self.get_external_report(pkg["package_id"]),
            "version_check": self.version_check(pkg["package_id"]),
        }

    # ------------------------------------------------------------------
    # 外部接收方与权限回收
    # ------------------------------------------------------------------

    def register_recipient(self, values: dict[str, Any]) -> dict[str, Any]:
        values = values or {}
        name = pick(values, "name", "recipient_name", "接收方名称", "接收人", "外部接收方", "名称")
        if not name or not str(name).strip():
            raise ControlledError("INVALID_PAYLOAD", "缺少外部接收方名称")
        recipient_id = str(pick(values, "recipient_id", "id", "接收方id", "接收方编号",
                                "recipient_no", default=new_id("RCP")))
        permission = str(pick(values, "permission", "permission_level", "保密权限", "权限等级",
                              "clearance", "密级", default="external"))
        clearance = as_list(pick(values, "clearance", "allowed_scopes", "获准范围", "权限范围",
                                default=["approved_summary", "citable_conclusion"]))
        recipient = {
            "recipient_id": recipient_id,
            "recipient_no": str(pick(values, "recipient_no", "接收方编号", default=recipient_id)),
            "name": str(name),
            "接收方名称": str(name),
            "organization": str(pick(values, "organization", "机构", "单位", "外部机构", default="")),
            "contact": str(pick(values, "contact", "联系方式", "邮箱", "电话", default="")),
            "permission": permission,
            "保密权限": permission,
            "clearance": [str(item) for item in clearance],
            "eligibility": "active",
            "status": "已授权",
            "authorized_at": now_iso(),
            "revoked_at": None,
            "revoke_reason": None,
            "revoked_by": None,
            "revocation_event_seq": None,
            "created_at": now_iso(),
        }
        self.repo.put("recipients", recipient_id, recipient)
        self._event(recipient_id, "recipient.registered", step="authorized",
                     data={"name": recipient["name"], "permission": permission})
        return recipient

    def list_recipients(self) -> list[dict[str, Any]]:
        return self.repo.list("recipients")

    def get_recipient(self, recipient_id: str) -> dict[str, Any]:
        rec = self.repo.get("recipients", str(recipient_id))
        if rec is None:
            raise ControlledError("RECIPIENT_NOT_FOUND", safe_message("RECIPIENT_NOT_FOUND"))
        return rec

    def revoke_recipient(
        self,
        recipient_id: str,
        reason: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        """回收接收方资格；级联使其名下所有有效签发失效，并记录台账序号。"""
        with self.repo.lock:
            rec = self.repo.get("recipients", str(recipient_id))
            if rec is None:
                raise ControlledError("RECIPIENT_NOT_FOUND", safe_message("RECIPIENT_NOT_FOUND"))
            revoked_at = now_iso()
            rec["eligibility"] = "revoked"
            rec["status"] = "权限已回收"
            rec["revoked_at"] = revoked_at
            rec["revoke_reason"] = reason or "人工复核回收接收权限"
            rec["revoked_by"] = operator or "人工复核"
            seq = self._event(
                rec["recipient_id"], "recipient.revoked", step="revoked",
                data={"reason": rec["revoke_reason"], "operator": rec["revoked_by"], "at": revoked_at},
            )
            rec["revocation_event_seq"] = seq
            self.repo.put("recipients", rec["recipient_id"], rec)

            affected: list[str] = []
            for issuance in self.repo.list("issuances"):
                if issuance.get("recipient_id") != rec["recipient_id"]:
                    continue
                if issuance.get("authorization_status") == "active":
                    issuance["authorization_status"] = "recipient_revoked"
                    issuance["revoked_at"] = revoked_at
                    issuance["revoke_reason"] = rec["revoke_reason"]
                    issuance.setdefault("revocations", []).append({
                        "scope": "recipient", "at": revoked_at, "reason": rec["revoke_reason"],
                        "operator": rec["revoked_by"], "event_seq": seq,
                    })
                    self.repo.put("issuances", issuance["issuance_id"], issuance)
                    self._event(issuance["issuance_id"], "issuance.revoked_cascade",
                                step="revoked", data={"by": "recipient_revoked", "event_seq": seq})
                    affected.append(issuance["issuance_id"])
        return {"ok": True, "message": "接收权限已回收，未授权领取将被拦截",
                "recipient": rec, "affected_issuances": affected, "revocation_event_seq": seq}

    def revoke_issuance(
        self,
        issuance_id: str,
        reason: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        with self.repo.lock:
            iss = self.repo.get("issuances", str(issuance_id))
            if iss is None:
                raise ControlledError("ISSUANCE_NOT_FOUND", safe_message("ISSUANCE_NOT_FOUND"))
            revoked_at = now_iso()
            seq = self._event(
                iss["issuance_id"], "issuance.revoked", step="revoked",
                data={"reason": reason or "人工复核回收受控包签发", "operator": operator or "人工复核",
                      "at": revoked_at},
            )
            iss["authorization_status"] = "revoked"
            iss["revoked_at"] = revoked_at
            iss["revoke_reason"] = reason or "人工复核回收受控包签发"
            iss["revoked_by"] = operator or "人工复核"
            iss["revocation_event_seq"] = seq
            iss.setdefault("revocations", []).append({
                "scope": "issuance", "at": revoked_at, "reason": iss["revoke_reason"],
                "operator": iss["revoked_by"], "event_seq": seq,
            })
            self.repo.put("issuances", iss["issuance_id"], iss)
        return {"ok": True, "message": "受控包签发已回收", "issuance": iss,
                "revocation_event_seq": seq}

    # ------------------------------------------------------------------
    # 签发受控报告包（冻结分范围快照）
    # ------------------------------------------------------------------

    def _resolve_scope_selection(
        self,
        pkg: dict[str, Any],
        values: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        ext = pkg.get("external_report") or {}
        allowed_summaries = {s["summary_id"]: s for s in ext.get("summaries", [])}
        allowed_conclusions = {c["conclusion_id"]: c for c in ext.get("conclusions", [])}

        req_sum = as_id_list(pick(values, "summary_ids", "summaries_scope", "summary_scope",
                                  "获准摘要编号", default=None))
        req_conc = as_id_list(pick(values, "conclusion_ids", "conclusions_scope", "conclusion_scope",
                                   "可引用结论编号", default=None))
        scope_obj = values.get("scope")
        flat: list[str] = []
        if isinstance(scope_obj, dict):
            if req_sum is None:
                req_sum = as_id_list(scope_obj.get("summary_ids") or scope_obj.get("summaries"))
            if req_conc is None:
                req_conc = as_id_list(scope_obj.get("conclusion_ids") or scope_obj.get("conclusions"))
            flat = as_id_list(scope_obj.get("ids") or scope_obj.get("items")) or []
        elif isinstance(scope_obj, (list, tuple)):
            flat = as_id_list(scope_obj)
        for sid in flat:
            if sid in allowed_summaries and req_sum is None:
                req_sum = [sid] if req_sum is None else [*req_sum, sid]
            elif sid in allowed_conclusions and req_conc is None:
                req_conc = [sid] if req_conc is None else [*req_conc, sid]

        if req_sum is None and req_conc is None and not flat:
            return list(allowed_summaries.values()), list(allowed_conclusions.values())

        selected_s: list[dict[str, Any]] = []
        selected_c: list[dict[str, Any]] = []
        for sid in req_sum or []:
            if sid not in allowed_summaries:
                raise ControlledError(
                    "SCOPE_NOT_APPROVED", safe_message("SCOPE_NOT_APPROVED"),
                    receipt={"requested_summary_ids": req_sum,
                             "allowed_summary_ids": list(allowed_summaries)},
                )
            selected_s.append(allowed_summaries[sid])
        for cid in req_conc or []:
            if cid not in allowed_conclusions:
                raise ControlledError(
                    "SCOPE_NOT_APPROVED", safe_message("SCOPE_NOT_APPROVED"),
                    receipt={"requested_conclusion_ids": req_conc,
                             "allowed_conclusion_ids": list(allowed_conclusions)},
                )
            selected_c.append(allowed_conclusions[cid])
        # 扁平 id 中未被识别为任一获准项的，按越权处理。
        known = set(allowed_summaries) | set(allowed_conclusions)
        unknown_flat = [sid for sid in flat if sid not in known]
        if unknown_flat:
            raise ControlledError(
                "SCOPE_NOT_APPROVED", safe_message("SCOPE_NOT_APPROVED"),
                receipt={"unknown_scope_ids": unknown_flat},
            )
        return selected_s, selected_c

    def issue_package(self, values: dict[str, Any]) -> dict[str, Any]:
        values = values or {}
        package_id = str(pick(values, "package_id", "package", "pkg_id", "受控包编号", "报告包编号",
                               "report_package_id", default=""))
        recipient_id = str(pick(values, "recipient_id", "recipient", "接收方id", "接收方编号",
                               "recipient_no", default=""))
        if not package_id:
            raise ControlledError("INVALID_PAYLOAD", "缺少受控报告包编号")
        if not recipient_id:
            raise ControlledError("INVALID_PAYLOAD", "缺少外部接收方编号")
        pkg = self._get_package(package_id)
        recipient = self.repo.get("recipients", recipient_id)
        if recipient is None:
            raise ControlledError("RECIPIENT_NOT_FOUND", safe_message("RECIPIENT_NOT_FOUND"),
                                 receipt={"recipient_id": recipient_id})
        if recipient.get("eligibility") != "active":
            raise ControlledError(
                "RECIPIENT_REVOKED", safe_message("RECIPIENT_REVOKED"),
                receipt=self._receipt("RECIPIENT_REVOKED", step="issuance",
                                      package=pkg, recipient_id=recipient_id),
            )
        selected_s, selected_c = self._resolve_scope_selection(pkg, values)
        if not selected_s and not selected_c:
            raise ControlledError("SCOPE_EMPTY", safe_message("SCOPE_EMPTY"),
                                  receipt=self._receipt("SCOPE_EMPTY", package=pkg))

        scope_items: list[dict[str, Any]] = []
        for item in selected_s:
            scope_items.append({"kind": "summary", "id": item["summary_id"],
                                "summary_id": item["summary_id"], "text": item["text"]})
        for item in selected_c:
            scope_items.append({"kind": "conclusion", "id": item["conclusion_id"],
                                "conclusion_id": item["conclusion_id"], "text": item["text"],
                                "citable": True})
        scope_hash = canonical_hash(
            {"summaries": [(i["summary_id"], i["text"]) for i in selected_s],
             "conclusions": [(i["conclusion_id"], i["text"]) for i in selected_c]}
        )
        # 签发范围出厂保密校验（快照文本来自已校验的对外报告）。
        assert_external_clean({"scope_items": scope_items})

        issuance_id = str(pick(values, "issuance_id", "issuance_no", "签发单号", default=new_id("ISS")))
        operator = str(pick(values, "issued_by", "operator", "签发人", "负责人", default=pkg.get("operator", "法务")))
        grant = {
            "credential_id": new_id("GRANT"),
            "token": secrets.token_hex(12),
            "step": "issued",
            "obtained_at": now_iso(),
        }
        issuance = {
            "issuance_id": issuance_id,
            "issuance_no": str(pick(values, "issuance_no", "签发单号", default=issuance_id)),
            "package_id": pkg["package_id"],
            "package_no": pkg.get("package_no"),
            "report_no": pkg.get("report_no"),
            "报告编号": pkg.get("报告编号"),
            "recipient_id": recipient["recipient_id"],
            "recipient_name": recipient["name"],
            "recipient_name_alias": recipient.get("接收方名称"),
            "issued_by": operator,
            "issued_at": now_iso(),
            "status": "已签发",
            "authorization_status": "active",
            "scope": {
                "summary_ids": [i["summary_id"] for i in selected_s],
                "conclusion_ids": [i["conclusion_id"] for i in selected_c],
                "items": scope_items,
                "opinion_ids": [],
                "includes_confidential_attachment": False,
            },
            "scope_hash": scope_hash,
            "grant_credential": grant,
            "deliveries": [],
            "delivery_count": 0,
            "revocations": [],
            "revoked_at": None,
            "revoke_reason": None,
            "revocation_event_seq": None,
        }
        self.repo.put("issuances", issuance_id, issuance)
        pkg["issuance_ids"] = [*pkg.get("issuance_ids", []), issuance_id]
        pkg["updated_at"] = now_iso()
        self.repo.put("packages", pkg["package_id"], pkg)
        seq = self._event(issuance_id, "issuance.created", step="issued",
                          data={"package_id": package_id, "recipient_id": recipient_id,
                                "scope_hash": scope_hash,
                                "summary_ids": issuance["scope"]["summary_ids"],
                                "conclusion_ids": issuance["scope"]["conclusion_ids"],
                                "grant_credential_id": grant["credential_id"]})
        issuance["created_event_seq"] = seq
        self.repo.put("issuances", issuance_id, issuance)
        return {"ok": True, "code": "ISSUED", "message": "受控报告包已按保密权限签发",
                "issuance": issuance, "issuance_id": issuance_id,
                "package_id": package_id, "recipient_id": recipient_id,
                "scope_hash": scope_hash}

    def list_issuances(self, package_id: str | None = None, recipient_id: str | None = None) -> list[dict[str, Any]]:
        rows = self.repo.list("issuances")
        if package_id:
            rows = [r for r in rows if r.get("package_id") == str(package_id)]
        if recipient_id:
            rows = [r for r in rows if r.get("recipient_id") == str(recipient_id)]
        return rows

    def get_issuance(self, issuance_id: str) -> dict[str, Any]:
        iss = self.repo.get("issuances", str(issuance_id))
        if iss is None:
            raise ControlledError("ISSUANCE_NOT_FOUND", safe_message("ISSUANCE_NOT_FOUND"))
        return iss

    # ------------------------------------------------------------------
    # 外部领取：分步管线 + 竞态留痕
    # ------------------------------------------------------------------

    def _step_entry(self, step: str, label: str, **detail: Any) -> dict[str, Any]:
        return {"step": step, "label": label, "at": now_iso(), **detail}

    def create_claim(self, values: dict[str, Any], *, auto_run: bool = True) -> dict[str, Any]:
        values = values or {}
        issuance_id = str(pick(values, "issuance_id", "issuance", "签发id", "签发单号", default=""))
        if not issuance_id:
            raise ControlledError("INVALID_PAYLOAD", "缺少签发记录编号 issuance_id")
        issuance = self.repo.get("issuances", issuance_id)
        if issuance is None:
            raise ControlledError("ISSUANCE_NOT_FOUND", safe_message("ISSUANCE_NOT_FOUND"),
                                 receipt=self._receipt("ISSUANCE_NOT_FOUND", step="requested"))
        recipient_id = str(pick(values, "recipient_id", "recipient", "接收方id", default="")
                           or issuance.get("recipient_id"))
        viewer = str(pick(values, "viewer", "viewer_name", "阅览人", "领取人", "申请人",
                          default=issuance.get("recipient_name", "")))
        channel = str(pick(values, "channel", "渠道", "领取渠道", default="external_portal"))
        claim_id = str(pick(values, "claim_id", "id", "领取单编号", default=new_id("CLM")))
        claim = {
            "claim_id": claim_id,
            "claim_no": claim_id,
            "领取单编号": claim_id,
            "issuance_id": issuance_id,
            "package_id": issuance.get("package_id"),
            "recipient_id": recipient_id,
            "viewer": viewer,
            "channel": channel,
            "status": "open",
            "current_step": "requested",
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "step_trail": [self._step_entry(
                "requested", STEP_LABELS["requested"],
                event_seq=self._event(claim_id, "claim.requested", step="requested",
                                       data={"issuance_id": issuance_id, "recipient_id": recipient_id,
                                             "channel": channel}),
            )],
            "credential": None,
            "package": None,
            "artifact": None,
            "receipt": None,
            "race": None,
        }
        self.repo.put("claims", claim_id, claim)
        self._hook("requested", {"claim_id": claim_id, "claim": claim})
        self.gate.point(claim_id, "requested")
        if not auto_run:
            return {"ok": True, "code": "CLAIM_OPEN", "message": "领取请求已受理，等待分步执行",
                    "claim": claim, "claim_id": claim_id}
        return self.run_claim(claim_id)

    def _get_claim(self, claim_id: str) -> dict[str, Any]:
        claim = self.repo.get("claims", str(claim_id))
        if claim is None:
            raise ControlledError("CLAIM_NOT_FOUND", safe_message("CLAIM_NOT_FOUND"))
        return claim

    def list_claims(
        self,
        *,
        issuance_id: str | None = None,
        recipient_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = self.repo.list("claims")
        if issuance_id:
            rows = [r for r in rows if r.get("issuance_id") == str(issuance_id)]
        if recipient_id:
            rows = [r for r in rows if r.get("recipient_id") == str(recipient_id)]
        if status:
            rows = [r for r in rows if r.get("status") == status]
        return rows

    def get_claim(self, claim_id: str) -> dict[str, Any]:
        return self._get_claim(claim_id)

    def _fail_claim(
        self,
        claim: dict[str, Any],
        code: str,
        step: str,
        *,
        extra_receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        issuance = self.repo.get("issuances", claim.get("issuance_id", ""))
        recipient = self.repo.get("recipients", claim.get("recipient_id", ""))
        receipt = self._receipt(code, step=step, claim=claim, issuance=issuance,
                                recipient_id=claim.get("recipient_id"))
        if extra_receipt:
            receipt.update(extra_receipt)
        claim["status"] = "failed"
        claim["current_step"] = step
        claim["updated_at"] = now_iso()
        claim["receipt"] = receipt
        claim["step_trail"].append(self._step_entry(
            step, f"{STEP_LABELS.get(step, step)}（拦截）",
            result="failed", code=code,
            event_seq=self._event(claim["claim_id"], "claim.failed", step=step,
                                  data={"code": code, "receipt_id": receipt["receipt_id"],
                                        "outbound_scope": receipt.get("outbound_scope")}),
        ))
        self.repo.put("claims", claim["claim_id"], claim)
        self.repo.put("receipts", receipt["receipt_id"], receipt)
        return claim

    def _step_authorize(self, claim: dict[str, Any]) -> dict[str, Any]:
        with self.repo.lock:
            claim = self._get_claim(claim["claim_id"])
            issuance = self.repo.get("issuances", claim.get("issuance_id", ""))
            recipient = self.repo.get("recipients", claim.get("recipient_id", ""))
            code = None
            if issuance is None:
                code = "ISSUANCE_NOT_FOUND"
            elif recipient is None:
                code = "RECIPIENT_NOT_FOUND"
            elif recipient.get("eligibility") != "active":
                code = "RECIPIENT_REVOKED"
            elif issuance.get("authorization_status") != "active":
                code = "ISSUANCE_REVOKED"
            elif not (issuance.get("scope") or {}).get("summary_ids") and not (issuance.get("scope") or {}).get("conclusion_ids"):
                code = "SCOPE_EMPTY"
            if code:
                return self._fail_claim(claim, code, "authorized")
            seq = self._event(claim["claim_id"], "claim.authorized", step="authorized",
                              data={"recipient_id": recipient["recipient_id"],
                                    "issuance_id": issuance["issuance_id"]})
            claim["current_step"] = "authorized"
            claim["updated_at"] = now_iso()
            claim["step_trail"].append(
                self._step_entry("authorized", STEP_LABELS["authorized"], event_seq=seq,
                                 eligibility="active")
            )
            self.repo.put("claims", claim["claim_id"], claim)
        self._hook("after_authorized", {"claim_id": claim["claim_id"], "claim": claim})
        return claim

    def _step_credential(self, claim: dict[str, Any]) -> dict[str, Any]:
        issuance = self.repo.get("issuances", claim["issuance_id"])
        seq = self._event(claim["claim_id"], "claim.credential_issued",
                          step=CREDENTIAL_STEP_CODE,
                          data={"scope_hash": (issuance or {}).get("scope_hash")})
        credential = {
            "credential_id": new_id("DCRED"),
            "delivery_credential_id": None,
            "token": secrets.token_hex(16),
            "step": "credential",
            "credential_step": CREDENTIAL_STEP_CODE,
            "obtained_step": "credential",
            "obtained_step_label": STEP_LABELS["credential"],
            "obtained_at": now_iso(),
            "event_seq": seq,
            "bound_claim_id": claim["claim_id"],
            "bound_issuance_id": claim["issuance_id"],
            "bound_scope_hash": (issuance or {}).get("scope_hash"),
        }
        credential["delivery_credential_id"] = credential["credential_id"]
        claim["credential"] = credential
        claim["current_step"] = "credential"
        claim["updated_at"] = now_iso()
        claim["step_trail"].append(self._step_entry(
            "credential", STEP_LABELS["credential"],
            credential_id=credential["credential_id"],
            credential_step=CREDENTIAL_STEP_CODE,
            event_seq=seq,
        ))
        self.repo.put("claims", claim["claim_id"], claim)
        self._hook("after_credential", {"claim_id": claim["claim_id"], "claim": claim})
        return claim

    def build_delivery_package(self, issuance: dict[str, Any], claim: dict[str, Any]) -> dict[str, Any]:
        """按签发时冻结的范围组装该接收方的外发文件对象（永不包含保密内容）。"""
        scope = issuance.get("scope") or {}
        summaries = [
            {"summary_id": item["summary_id"], "text": item["text"]}
            for item in scope.get("items", []) if item.get("kind") == "summary"
        ]
        conclusions = [
            {"conclusion_id": item["conclusion_id"], "text": item["text"], "citable": True}
            for item in scope.get("items", []) if item.get("kind") == "conclusion"
        ]
        payload = {
            "document_type": "controlled_report_external_package",
            "文件类型": "受控报告包（对外交付件）",
            "package_id": issuance.get("package_id"),
            "report_no": issuance.get("report_no"),
            "报告编号": issuance.get("报告编号") or issuance.get("report_no"),
            "issuance_id": issuance["issuance_id"],
            "issuance_no": issuance.get("issuance_no"),
            "claim_id": claim["claim_id"],
            "recipient": {
                "recipient_id": issuance.get("recipient_id"),
                "name": issuance.get("recipient_name"),
            },
            "issued_at": issuance.get("issued_at"),
            "delivered_at": now_iso(),
            "summaries": summaries,
            "获准摘要": [item["text"] for item in summaries],
            "conclusions": conclusions,
            "可引用结论": [item["text"] for item in conclusions],
            "share_scope": {
                "summary_ids": scope.get("summary_ids", []),
                "conclusion_ids": scope.get("conclusion_ids", []),
                "scope_hash": issuance.get("scope_hash"),
            },
            "share_notice": "本件仅含已获准共享的摘要与可引用结论；结论编号供内部复核回查原依据，保密附件不在本件范围内。",
        }
        assert_external_clean(payload)
        return payload

    def _step_assemble(self, claim: dict[str, Any]) -> dict[str, Any]:
        issuance = self.repo.get("issuances", claim["issuance_id"])
        try:
            package_payload = self.build_delivery_package(issuance, claim)
        except ControlledError as exc:
            return self._fail_claim(claim, exc.code or "SECRET_GUARD_BLOCKED", "assembled")
        content_hash = canonical_hash(package_payload)
        file_name = f"controlled_package_{claim['claim_id']}.json"
        artifact_path = self._write_outbox(claim["claim_id"], file_name,
                                           json.dumps(package_payload, ensure_ascii=False, indent=2))
        seq = self._event(claim["claim_id"], "claim.assembled", step="assembled",
                          data={"content_hash": content_hash, "file_name": file_name})
        claim["package"] = package_payload
        claim["artifact"] = {
            "file_name": file_name,
            "media_type": "application/json; charset=utf-8",
            "content_hash": content_hash,
            "artifact_path": artifact_path,
            "formats": ["json", "markdown"],
        }
        claim["current_step"] = "assembled"
        claim["updated_at"] = now_iso()
        claim["step_trail"].append(self._step_entry(
            "assembled", STEP_LABELS["assembled"], content_hash=content_hash,
            file_name=file_name, event_seq=seq,
        ))
        self.repo.put("claims", claim["claim_id"], claim)
        self._hook("after_assembled", {"claim_id": claim["claim_id"], "claim": claim})
        return claim

    def _write_outbox(self, claim_id: str, file_name: str, content: str) -> str | None:
        try:
            out_dir = Path(os.environ.get("CONTROLLED_OUTBOX", "runtime/controlled_outbox"))
            out_dir.mkdir(parents=True, exist_ok=True)
            path = out_dir / f"{claim_id}_{file_name}"
            path.write_text(content, encoding="utf-8")
            return str(path)
        except Exception:
            return None

    def _race_assessment(self, claim: dict[str, Any], issuance: dict[str, Any] | None,
                         recipient: dict[str, Any] | None) -> dict[str, Any]:
        cred_seq = (claim.get("credential") or {}).get("event_seq")
        rev_seq = None
        rev_at = None
        if recipient and recipient.get("revocation_event_seq"):
            rev_seq = recipient["revocation_event_seq"]
            rev_at = recipient.get("revoked_at")
        if issuance and issuance.get("revocation_event_seq") and (rev_seq is None or issuance["revocation_event_seq"] > rev_seq):
            rev_seq = issuance["revocation_event_seq"]
            rev_at = issuance.get("revoked_at")
        assessment: dict[str, Any] = {
            "credential_step": CREDENTIAL_STEP_CODE,
            "credential_obtained_at": (claim.get("credential") or {}).get("obtained_at"),
            "credential_event_seq": cred_seq,
            "revocation_event_seq": rev_seq,
            "revocation_at": rev_at,
            "conflict_during_flight": bool(rev_seq and cred_seq),
        }
        if rev_seq and cred_seq:
            if int(cred_seq) < int(rev_seq):
                assessment["ordering"] = "credential_before_revocation"
                assessment["lawful_delivery_basis_step"] = "credential"
                assessment["policy"] = "交付凭据在回收生效前的 credential 步骤合法取得，在途领取按凭据完成交付并全程留痕"
            elif int(rev_seq) < int(cred_seq):
                assessment["ordering"] = "revocation_before_credential"
                assessment["policy"] = "回收先于交付凭据取得，授权步骤应已拦截"
            else:
                assessment["ordering"] = "same_sequence"
        else:
            assessment["ordering"] = "no_revocation"
        return assessment

    def _step_deliver(self, claim: dict[str, Any]) -> dict[str, Any]:
        with self.repo.lock:
            claim = self._get_claim(claim["claim_id"])
            issuance = self.repo.get("issuances", claim["issuance_id"])
            recipient = self.repo.get("recipients", claim.get("recipient_id", ""))
            race = self._race_assessment(claim, issuance, recipient)
            claim["race"] = race
            claim["status"] = "delivered"
            claim["current_step"] = "delivered"
            claim["delivered_at"] = now_iso()
            claim["updated_at"] = claim["delivered_at"]
            attribution = {
                "claim_id": claim["claim_id"],
                "issuance_id": claim["issuance_id"],
                "package_id": claim.get("package_id"),
                "recipient_id": claim.get("recipient_id"),
                "recipient_name": (recipient or {}).get("name") or (issuance or {}).get("recipient_name"),
                "viewer": claim.get("viewer"),
                "channel": claim.get("channel"),
                "delivered_at": claim["delivered_at"],
                "credential_id": (claim.get("credential") or {}).get("credential_id"),
                "credential_step": CREDENTIAL_STEP_CODE,
                "content_hash": (claim.get("artifact") or {}).get("content_hash"),
            }
            if issuance is not None:
                issuance.setdefault("deliveries", []).append(attribution)
                issuance["delivery_count"] = len(issuance["deliveries"])
                issuance["last_delivered_at"] = claim["delivered_at"]
                self.repo.put("issuances", issuance["issuance_id"], issuance)
            seq = self._event(claim["claim_id"], "claim.delivered", step="delivered",
                              data={"attribution": attribution, "race_ordering": race.get("ordering")})
            claim["step_trail"].append(self._step_entry(
                "delivered", STEP_LABELS["delivered"], event_seq=seq,
                viewer_attribution=attribution,
            ))
            self.repo.put("claims", claim["claim_id"], claim)
        self._hook("before_delivered", {"claim_id": claim["claim_id"], "claim": claim})
        return claim

    def _claim_result(self, claim: dict[str, Any]) -> dict[str, Any]:
        if claim.get("status") == "delivered":
            return {
                "ok": True,
                "code": "DELIVERED",
                "message": "受控报告包已交付，阅览归属已随签发留痕",
                "claim": claim,
                "claim_id": claim["claim_id"],
                "issuance_id": claim["issuance_id"],
                "package_id": claim.get("package_id"),
                "credential_step": (claim.get("credential") or {}).get("credential_step"),
                "credential": claim.get("credential"),
                "package": claim.get("package"),
                "artifact": claim.get("artifact"),
                "race": claim.get("race"),
            }
        receipt = claim.get("receipt") or self._receipt("CLAIM_NOT_FOUND", claim=claim)
        return {
            "ok": False,
            "code": receipt.get("code", "CLAIM_FAILED"),
            "message": receipt.get("message") or safe_message(receipt.get("code", "")),
            "claim": claim,
            "claim_id": claim["claim_id"],
            "issuance_id": claim.get("issuance_id"),
            "receipt": receipt,
        }

    def run_claim(self, claim_id: str) -> dict[str, Any]:
        """从当前步骤继续执行整条领取管线（已完成的步骤不重复）。"""
        claim = self._get_claim(claim_id)
        if claim.get("status") in {"delivered", "failed"}:
            return self._claim_result(claim)
        for step in ("authorized", "credential", "assembled", "delivered"):
            if any(t.get("step") == step for t in claim.get("step_trail", [])):
                continue
            self.gate.point(claim_id, f"before_{step}") if step != "authorized" else self.gate.point(claim_id, "before_authorized")
            handler = {
                "authorized": self._step_authorize,
                "credential": self._step_credential,
                "assembled": self._step_assemble,
                "delivered": self._step_deliver,
            }[step]
            claim = handler(claim)
            if claim.get("status") == "failed":
                return self._claim_result(claim)
            self.gate.point(claim_id, f"after_{step}")
        return self._claim_result(claim)

    def advance_claim(self, claim_id: str) -> dict[str, Any]:
        """只推进下一个管线步骤（供人工复核式分步领取/测试）。"""
        claim = self._get_claim(claim_id)
        if claim.get("status") in {"delivered", "failed"}:
            return self._claim_result(claim)
        for step in ("authorized", "credential", "assembled", "delivered"):
            if any(t.get("step") == step for t in claim.get("step_trail", [])):
                continue
            self.gate.point(claim_id, f"before_{step}" if step != "authorized" else "before_authorized")
            handler = {
                "authorized": self._step_authorize,
                "credential": self._step_credential,
                "assembled": self._step_assemble,
                "delivered": self._step_deliver,
            }[step]
            claim = handler(claim)
            if claim.get("status") == "failed":
                return self._claim_result(claim)
            self.gate.point(claim_id, f"after_{step}")
            return self._claim_result(claim)
        return self._claim_result(claim)

    # ------------------------------------------------------------------
    # 外发文件渲染 / 失败回执 / 证据回查
    # ------------------------------------------------------------------

    def render_external_markdown(self, package_payload: dict[str, Any]) -> str:
        lines = [
            f"# {package_payload.get('文件类型', '受控报告包（对外交付件）')}",
            "",
            f"- 报告编号：{package_payload.get('report_no', '')}",
            f"- 签发单号：{package_payload.get('issuance_no', '')}",
            f"- 领取单号：{package_payload.get('claim_id', '')}",
            f"- 接收方：{(package_payload.get('recipient') or {}).get('name', '')}",
            f"- 交付时间：{package_payload.get('delivered_at', '')}",
            "",
            "## 获准共享摘要",
        ]
        for index, item in enumerate(package_payload.get("summaries", []), start=1):
            lines.append(f"{index}. {item.get('text', '')}")
        lines += ["", "## 可引用结论"]
        for index, item in enumerate(package_payload.get("conclusions", []), start=1):
            lines.append(f"{index}. 【{item.get('conclusion_id')}】{item.get('text', '')}")
        lines += ["", f"> {package_payload.get('share_notice', '')}", ""]
        text = "\n".join(lines)
        assert_external_clean({"markdown": text})
        return text

    def claim_file(self, claim_id: str, fmt: str = "json") -> tuple[str, str, str]:
        claim = self._get_claim(claim_id)
        if claim.get("status") != "delivered" or not claim.get("package"):
            raise ControlledError(
                "CLAIM_NOT_DELIVERED", safe_message("CLAIM_NOT_DELIVERED"),
                receipt=claim.get("receipt") or self._receipt("CLAIM_NOT_DELIVERED", claim=claim),
            )
        if fmt == "markdown" or fmt == "md":
            content = self.render_external_markdown(claim["package"])
            return content, "text/markdown; charset=utf-8", f"controlled_package_{claim_id}.md"
        content = json.dumps(claim["package"], ensure_ascii=False, indent=2)
        assert_external_clean(json.loads(content))
        return content, "application/json; charset=utf-8", f"controlled_package_{claim_id}.json"

    def list_receipts(self) -> list[dict[str, Any]]:
        return self.repo.list("receipts")

    def get_issuance_evidence(self, issuance_id: str) -> dict[str, Any]:
        iss = self.get_issuance(issuance_id)
        pkg = self.repo.get("packages", iss.get("package_id", ""))
        used_citations: list[dict[str, Any]] = []
        for item in (iss.get("scope") or {}).get("items", []):
            entry: dict[str, Any] = dict(item)
            if item.get("kind") == "conclusion" and pkg is not None:
                entry["citation"] = (pkg.get("citations") or {}).get(item["id"])
                entry["basis"] = self.resolve_citation(pkg, item["id"])
            used_citations.append(entry)
        claims = [
            {
                "claim_id": c.get("claim_id"),
                "status": c.get("status"),
                "created_at": c.get("created_at"),
                "current_step": c.get("current_step"),
                "credential_step": (c.get("credential") or {}).get("credential_step"),
                "credential_obtained_at": (c.get("credential") or {}).get("obtained_at"),
                "step_trail": c.get("step_trail", []),
                "race": c.get("race"),
                "receipt": c.get("receipt"),
                "viewer": c.get("viewer"),
            }
            for c in self.list_claims(issuance_id=issuance_id)
        ]
        events = list(self.repo.events(issuance_id))
        for claim in self.list_claims(issuance_id=issuance_id):
            events.extend(self.repo.events(claim["claim_id"]))
        # 接收方权限回收事件登记在接收方聚合下，复核竞态时必须一并回查。
        if iss.get("recipient_id"):
            events.extend(self.repo.events(str(iss["recipient_id"])))
        events.sort(key=lambda e: e["seq"])
        deduped_events: list[dict[str, Any]] = []
        seen_seqs: set[int] = set()
        for event in events:
            if event["seq"] not in seen_seqs:
                seen_seqs.add(event["seq"])
                deduped_events.append(event)
        events = deduped_events
        return {
            "ok": True,
            "issuance": iss,
            "package": {
                "package_id": pkg.get("package_id") if pkg else iss.get("package_id"),
                "report_no": pkg.get("report_no") if pkg else iss.get("report_no"),
                "title": pkg.get("title") if pkg else None,
            } if pkg else {"package_id": iss.get("package_id"), "report_no": iss.get("report_no")},
            "outbound_scope": iss.get("scope"),
            "scope_hash": iss.get("scope_hash"),
            "used_citations": used_citations,
            "claims": claims,
            "delivery_attributions": iss.get("deliveries", []),
            "revocations": iss.get("revocations", []),
            "ledger_events": events,
            "credential_step_catalog": [
                {"code": code, "label": label} for code, label in PIPELINE_STEPS
            ] + [{"code": CREDENTIAL_STEP_CODE, "label": "交付凭据取得（规范步骤码）"}],
        }

    def get_package_evidence(self, package_id: str) -> dict[str, Any]:
        pkg = self._get_package(package_id)
        issuances = self.list_issuances(package_id=package_id)
        return {
            "ok": True,
            "package_id": package_id,
            "report_no": pkg.get("report_no"),
            "title": pkg.get("title"),
            "internal_version": pkg.get("internal_version", 1),
            "external_hash": (pkg.get("external_report") or {}).get("content_hash"),
            "citation_index": pkg.get("citations", {}),
            "opinions": pkg.get("opinions", []),
            "issuances": [self.get_issuance_evidence(iss["issuance_id"]) for iss in issuances],
            "ledger_events": self.repo.events(package_id),
        }

    # ------------------------------------------------------------------
    # 通用动作通道分派（ReportService 等复用）
    # ------------------------------------------------------------------

    def dispatch_workflow(self, action: str, entry_id: int | str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """把通用动作通道里的工作流动作词分派到对应方法。"""
        params = dict(params or {})
        method_name = self.WORKFLOW_ACTIONS.get(action, action)
        method = getattr(self, method_name, None)
        if method is None or not callable(method):
            raise ControlledError("INVALID_PAYLOAD", f"不支持的受控包动作：{action}")
        # 通用资源动作的 entry_id 在工作流里当作相关聚合 id 的兜底。
        if method_name == "create_package":
            return method(params)
        if method_name == "add_opinion":
            pid = params.get("package_id") or params.get("受控包编号") or str(entry_id)
            return method(pid, params)
        if method_name == "version_check":
            pid = params.get("package_id") or str(entry_id)
            return method(pid)
        if method_name == "register_recipient":
            return method(params)
        if method_name == "revoke_recipient":
            rid = params.get("recipient_id") or params.get("接收方id") or str(entry_id)
            return method(rid, params.get("reason") or params.get("reason_text"),
                          params.get("operator"))
        if method_name == "revoke_issuance":
            iid = params.get("issuance_id") or params.get("签发id") or str(entry_id)
            return method(iid, params.get("reason") or params.get("reason_text"),
                          params.get("operator"))
        if method_name == "issue_package":
            params.setdefault("package_id", str(entry_id))
            return method(params)
        if method_name == "create_claim":
            params.setdefault("issuance_id", str(entry_id))
            return method(params)
        if method_name == "get_issuance_evidence":
            return method(str(params.get("issuance_id") or entry_id))
        return method(params)

    # ---- 中文方法别名（便于按业务语言直接驱动） ----

    def 生成受控报告包(self, values: dict[str, Any]) -> dict[str, Any]:
        return self.create_package(values)

    def 登记外部接收方(self, values: dict[str, Any]) -> dict[str, Any]:
        return self.register_recipient(values)

    def 签发受控报告包(self, values: dict[str, Any]) -> dict[str, Any]:
        return self.issue_package(values)

    def 外部领取(self, values: dict[str, Any]) -> dict[str, Any]:
        return self.create_claim(values)

    def 回收接收权限(self, recipient_id: str, reason: str | None = None) -> dict[str, Any]:
        return self.revoke_recipient(recipient_id, reason)

    def 补录保密意见(self, package_id: str, values: dict[str, Any]) -> dict[str, Any]:
        return self.add_opinion(package_id, values)

    def 回查结论依据(self, package_id: str, conclusion_id: str) -> dict[str, Any]:
        return self.trace_conclusion(package_id, conclusion_id)


#: 进程内单例：HTTP 路由与通用服务注册表共用同一份台账与闸门。
controlled_package_service = ControlledPackageService()
